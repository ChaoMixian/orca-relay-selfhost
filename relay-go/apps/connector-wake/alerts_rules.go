package main

// Port of cloud/apps/connector-wake/src/alerts-rules.ts (and the shared
// thresholds half of cloud/apps/relay-edge/src/alerts-rules.ts).
//
// Wake alert rules over per-window counts of the wake dataset. Messages carry
// counts and shares only, never a host or account id.

import (
	"fmt"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// AlertsEnv is the alerts Worker's environment. AlertState replaces the
// ALERT_STATE KV binding; nil means every breaching run posts.
type AlertsEnv struct {
	AccountID           string
	Dataset             string
	Environment         string
	AEReadToken         string
	AlertWebhookURL     string
	MinVolume           string
	EdgeProbeURL        string
	ReconnectSurgeMin   string
	CFGraphQLToken      string
	CFGraphQLUseAEToken string
	CFScriptName        string
	CFDoNamespaceIDs    string
	CFErrorsMin         string
	CFErrorsPct         string

	// RECONNECT_SURGE_MIN is reconnect-surge's floor on both late reconnects
	// and drops. no-socket-share fires above NO_SOCKET_PCT percent of wakes,
	// at >= NO_SOCKET_MIN wakes.
	NoSocketPct string
	NoSocketMin string
	// auth-refusals needs at least AUTH_MIN_UPGRADES per window, and never
	// less than MIN_VOLUME; below it auth-refusals-low-volume needs
	// LOW_VOLUME_401_MIN refusals.
	AuthMinUpgrades string
	// ALERTS_OFF is a comma-separated list of rule ids never evaluated.
	AlertsOff string
	// AlertState is where firing state lives (alerts.ts).
	AlertState KVStore

	HTTPClient *http.Client
	Logger     *log.Logger
	Now        func() time.Time
}

// KVStore is the ALERT_STATE binding.
type KVStore interface {
	Get(key string) ([]byte, bool, error)
	Put(key string, value []byte) error
}

// Counts is one window's counts.
type Counts map[string]float64

// Thresholds are the parsed alert thresholds.
type Thresholds struct {
	MinVolume       float64
	SurgeMin        float64
	CFErrorsMin     float64
	CFErrorsPct     float64
	NoSocketPct     float64
	NoSocketMin     float64
	ProbesPerWindow float64
	AuthMinUpgrades float64
}

const (
	// WINDOW_MIN is the window each run judges.
	WINDOW_MIN = 15
	// PROBE_EVERY_MIN: the cron runs every 5 min, and each run's edge probe is
	// one refused upgrade.
	PROBE_EVERY_MIN    = 5
	adminFailuresMin   = 3
	wakeErrorsMin      = 3
	lowVolume401Min    = 5
	recoveredShare     = 0.5
	lateReconnectMS    = 30_000
	lateReconnectMaxMS = 3_600_000
)

var gracefulCloses = []string{"1000", "1001", "1005", "4409"}

func positive(value string, fallback float64) float64 {
	if value == "" {
		return fallback
	}
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0
	}
	parsed, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed < 0 {
		return fallback
	}
	return parsed
}

// ThresholdsFromEnv parses the thresholds.
func ThresholdsFromEnv(env *AlertsEnv) Thresholds {
	probes := 0.0
	if env.EdgeProbeURL != "" {
		probes = float64(WINDOW_MIN/PROBE_EVERY_MIN + 1)
	}
	return Thresholds{
		MinVolume:       positive(env.MinVolume, 200),
		SurgeMin:        positive(env.ReconnectSurgeMin, 50),
		CFErrorsMin:     positive(env.CFErrorsMin, 20),
		CFErrorsPct:     positive(env.CFErrorsPct, 1),
		NoSocketPct:     positive(env.NoSocketPct, 5),
		NoSocketMin:     positive(env.NoSocketMin, 50),
		ProbesPerWindow: probes,
		AuthMinUpgrades: math.Max(positive(env.AuthMinUpgrades, 200), positive(env.MinVolume, 200)),
	}
}

// Column is one SQL sum.
type Column struct {
	Name string
	SQL  string
}

// COLUMNS holds each column the SQL sums per minute, weighted by Analytics
// Engine sampling. blobs: [event, label, version, reason, place]; double1 is
// the event's value (a wake event's value is its host count).
var COLUMNS = []Column{
	{"socket_open", "sumIf(_sample_interval, blob1 = 'socket_open')"},
	{"refuse_401", "sumIf(_sample_interval, blob1 = 'refuse' AND blob4 = 'token')"},
	{"refuse_country", "sumIf(_sample_interval, blob1 = 'refuse' AND blob4 = 'country')"},
	{"keys_unavailable", "sumIf(_sample_interval, blob1 = 'upgrade' AND blob2 = 'keys_unavailable')"},
	{"object_unavailable", "sumIf(_sample_interval, blob1 = 'upgrade' AND blob2 = 'object_unavailable')"},
	{"admin_failures", "sumIf(_sample_interval, blob1 = 'admin' AND blob2 != '200')"},
	{"wakes", "sumIf(_sample_interval * double1, blob1 = 'wake')"},
	{"wake_no_socket", "sumIf(_sample_interval * double1, blob1 = 'wake' AND blob2 = 'no_socket')"},
	{"wake_error", "sumIf(_sample_interval * double1, blob1 = 'wake' AND blob2 = 'error')"},
	{"events", "sumIf(_sample_interval, blob1 != 'refuse')"},
	{"reconnects", "sumIf(_sample_interval, blob1 = 'reconnect_gap')"},
	{"reconnects_late", fmt.Sprintf("sumIf(_sample_interval, blob1 = 'reconnect_gap' AND double1 > %d AND double1 <= %d)", lateReconnectMS, lateReconnectMaxMS)},
	{"drops", fmt.Sprintf("sumIf(_sample_interval, blob1 = 'socket_close' AND blob2 NOT IN (%s))", quoteList(gracefulCloses))},
	{"replaced", "sumIf(_sample_interval, blob1 = 'socket_open' AND blob2 = 'replaced')"},
}

func quoteList(values []string) string {
	quoted := make([]string, len(values))
	for i, value := range values {
		quoted[i] = "'" + value + "'"
	}
	return strings.Join(quoted, ", ")
}

// SQL is the per-minute query before atSec (0 = the last minute), so one query
// gives both windows. atSec is the run's scheduled time, never NOW().
func SQL(dataset string, fromMin int, atSec int64) string {
	lines := make([]string, len(COLUMNS))
	for i, column := range COLUMNS {
		lines[i] = "  " + column.SQL + " AS " + column.Name
	}
	return fmt.Sprintf(`
SELECT
  intDiv(%d - toUInt32(timestamp), 60) AS ago,
%s
FROM %s
WHERE timestamp > toDateTime(%d) AND timestamp <= toDateTime(%d)
GROUP BY ago
FORMAT JSON`, atSec, strings.Join(lines, ",\n"), dataset, atSec-int64(fromMin*60), atSec)
}

// Rule is one alert rule.
type Rule struct {
	ID       string
	Describe func(Counts, Thresholds) string
	Breach   func(Counts, Thresholds, Counts, bool) bool
	// Holds: once firing, whether it still is. nil means breach again.
	Holds func(Counts, Thresholds) bool
}

func pct(a, b float64) float64 {
	if b > 0 {
		return 100 * a / b
	}
	return 0
}

func upgrades(c Counts) float64 {
	return c["socket_open"] + c["refuse_401"] + c["refuse_country"] + c["keys_unavailable"] + c["object_unavailable"]
}

func refusals401(c Counts, t Thresholds) float64 {
	value := c["refuse_401"] - t.ProbesPerWindow
	if value < 0 {
		return 0
	}
	return value
}

func surged(now, before float64, t Thresholds) bool {
	return now > 0 && now >= math.Max(3*before, t.SurgeMin)
}

func unrecovered(c, prior Counts) bool {
	return math.Max(0, c["reconnects"]-prior["reconnects"]) < recoveredShare*(c["drops"]-prior["drops"])
}

func harmfulDrops(c Counts, t Thresholds, prior Counts) bool {
	return surged(c["drops"], prior["drops"], t) && (unrecovered(c, prior) || c["wake_error"] >= wakeErrorsMin)
}

// RULES are the wake alert rules, in the order they evaluate.
var RULES = []Rule{
	{
		// A desktop refused at upgrade falls back to long-poll; a spike means
		// good tokens are refused.
		ID: "auth-refusals",
		Breach: func(c Counts, t Thresholds, prior Counts, hasPrior bool) bool {
			return upgrades(c) >= t.AuthMinUpgrades && refusals401(c, t) >= lowVolume401Min && pct(refusals401(c, t), upgrades(c)) > 0.5
		},
		Describe: func(c Counts, t Thresholds) string {
			return fmt.Sprintf("401 refusals %.0f = %.2f%% of upgrades", refusals401(c, t), pct(refusals401(c, t), upgrades(c)))
		},
	},
	{
		// Below the share rules' volume a handful of 401s is still worth a look.
		ID: "auth-refusals-low-volume",
		Breach: func(c Counts, t Thresholds, prior Counts, hasPrior bool) bool {
			return upgrades(c) < t.AuthMinUpgrades && refusals401(c, t) >= lowVolume401Min
		},
		Describe: func(c Counts, t Thresholds) string {
			return fmt.Sprintf("401 refusals %.0f in %d min at low volume (%.0f upgrades)", refusals401(c, t), WINDOW_MIN, upgrades(c))
		},
	},
	{
		// Sockets dropped en masse and the desktops did not come straight back:
		// late reconnects surged, or drops surged and few extra reconnects
		// followed or wakes failed; or sockets were stuck open and every desktop
		// replaced its own (4409) at once.
		ID: "reconnect-surge",
		Breach: func(c Counts, t Thresholds, prior Counts, hasPrior bool) bool {
			if !hasPrior {
				return false
			}
			lateSurge := surged(c["reconnects_late"], prior["reconnects_late"], t)
			replaceSurge := surged(c["replaced"], prior["replaced"], t)
			return lateSurge || harmfulDrops(c, t, prior) || replaceSurge
		},
		Describe: func(c Counts, t Thresholds) string {
			return fmt.Sprintf("drops %.0f, reconnects %.0f (%.0f %d s - %d h late), replaced sockets %.0f, failed wakes %.0f in %d min",
				c["drops"], c["reconnects"], c["reconnects_late"], lateReconnectMS/1000, lateReconnectMaxMS/3_600_000, c["replaced"], c["wake_error"], WINDOW_MIN)
		},
	},
	{
		// Upgrades whose forward to the host's object failed.
		ID: "object-unavailable",
		Breach: func(c Counts, t Thresholds, prior Counts, hasPrior bool) bool {
			return c["object_unavailable"] > t.CFErrorsMin && pct(c["object_unavailable"], upgrades(c)) > t.CFErrorsPct
		},
		Describe: func(c Counts, t Thresholds) string {
			return fmt.Sprintf("upgrades whose object forward failed %.0f = %.1f%% of %.0f upgrades in %d min",
				c["object_unavailable"], pct(c["object_unavailable"], upgrades(c)), upgrades(c), WINDOW_MIN)
		},
	},
	{
		// The connector's publisher calls refused: its key, issuer or body is
		// wrong.
		ID: "admin-failures",
		Breach: func(c Counts, t Thresholds, prior Counts, hasPrior bool) bool {
			return c["admin_failures"] >= adminFailuresMin
		},
		Describe: func(c Counts, t Thresholds) string {
			return fmt.Sprintf("%.0f failed admin calls in %d min", c["admin_failures"], WINDOW_MIN)
		},
	},
	{
		// A wake that reached an object but failed there.
		ID: "wake-errors",
		Breach: func(c Counts, t Thresholds, prior Counts, hasPrior bool) bool {
			return c["wake_error"] >= wakeErrorsMin
		},
		Describe: func(c Counts, t Thresholds) string {
			return fmt.Sprintf("%.0f wakes failed in %d min, of %.0f wakes", c["wake_error"], WINDOW_MIN, c["wakes"])
		},
	},
	{
		// Wakes for hosts the connector believes are on wake that have no socket
		// here.
		ID: "no-socket-share",
		Breach: func(c Counts, t Thresholds, prior Counts, hasPrior bool) bool {
			return c["wakes"] >= t.NoSocketMin && pct(c["wake_no_socket"], c["wakes"]) > t.NoSocketPct
		},
		Describe: func(c Counts, t Thresholds) string {
			return fmt.Sprintf("wakes with no socket %.0f = %.1f%% of %.0f wakes", c["wake_no_socket"], pct(c["wake_no_socket"], c["wakes"]), c["wakes"])
		},
	},
	{
		// Dead man: sockets, wakes and admin calls stopped after a window that
		// had some.
		ID: "silent",
		Breach: func(c Counts, t Thresholds, prior Counts, hasPrior bool) bool {
			return hasPrior && prior["events"] >= t.MinVolume && c["events"] == 0
		},
		// Still silent until events come back, however long ago traffic stopped.
		Holds: func(c Counts, t Thresholds) bool { return c["events"] == 0 },
		Describe: func(c Counts, t Thresholds) string {
			return fmt.Sprintf("no wake events in %d min", WINDOW_MIN)
		},
	},
	{
		// Worker / Durable Object invocations that ended in an error.
		ID: "cloudflare-errors",
		Breach: func(c Counts, t Thresholds, prior Counts, hasPrior bool) bool {
			return c["cf_errors"] > t.CFErrorsMin && pct(c["cf_errors"], c["cf_invocations"]) > t.CFErrorsPct
		},
		Describe: func(c Counts, t Thresholds) string {
			return fmt.Sprintf("Worker/Durable Object errors %.0f = %.1f%% of %.0f invocations in %d min",
				c["cf_errors"], pct(c["cf_errors"], c["cf_invocations"]), c["cf_invocations"], WINDOW_MIN)
		},
	},
}

func (env *AlertsEnv) logger() *log.Logger {
	if env.Logger != nil {
		return env.Logger
	}
	return log.Default()
}

func (env *AlertsEnv) httpClient() *http.Client {
	if env.HTTPClient != nil {
		return env.HTTPClient
	}
	return http.DefaultClient
}

func (env *AlertsEnv) now() time.Time {
	if env.Now != nil {
		return env.Now()
	}
	return time.Now()
}
