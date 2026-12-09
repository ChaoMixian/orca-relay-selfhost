package main

// Port of cloud/apps/connector-wake/src/alerts.ts.
//
// Wake alerts: its own instance of the relay edge's alerts cron Worker,
// deployed apart from the wake Worker so it keeps running when that is broken.
// Every 5 min it reads the wake dataset over the SQL API. As Alertmanager: a
// rule posts FIRING when it breaches and is not already firing, STILL FIRING
// once an hour while it holds, and RESOLVED once when it stops. Which rules are
// firing lives in ALERT_STATE (one key), so a skipped run, a failed read or late
// data never loses an alert; without that binding every breaching run posts.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/connector-contract"
)

const (
	// LAG_MIN: Analytics Engine ingestion is not instant.
	LAG_MIN   = 2
	REPEAT_MS = 60 * 60_000
	stateKey  = "firing"
	// connectorWakeScriptName is the Worker whose errors cloudflare-errors
	// reads.
	connectorWakeScriptName = "orca-connector-wake"
)

// Minute is one minute's counts.
type Minute struct {
	Ago    int
	Counts Counts
}

// FiringEntry is per firing rule: when it started and when it was last posted
// (epoch ms of the run's schedule; 0 while its FIRING post has not been
// accepted yet).
type FiringEntry struct {
	Since    int64 `json:"since"`
	Notified int64 `json:"notified"`
}

// Firing is the ALERT_STATE value.
type Firing map[string]FiringEntry

func analyticsMinutes(ctx context.Context, env *AlertsEnv, fromMin int, atSec int64) ([]Minute, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://api.cloudflare.com/client/v4/accounts/"+env.AccountID+"/analytics_engine/sql",
		strings.NewReader(SQL(env.Dataset, fromMin, atSec)))
	if err != nil {
		return nil, err
	}
	request.Header.Set("authorization", "Bearer "+env.AEReadToken)
	response, err := env.httpClient().Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("analytics query failed: %d", response.StatusCode)
	}
	var body struct {
		Data []map[string]json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		return nil, err
	}
	minutes := make([]Minute, 0, len(body.Data))
	for _, row := range body.Data {
		ago := int(rowNumber(row["ago"]))
		counts := Counts{}
		for key, raw := range row {
			if key == "ago" {
				continue
			}
			counts[key] = rowNumber(raw)
		}
		minutes = append(minutes, Minute{Ago: ago, Counts: counts})
	}
	return minutes, nil
}

// rowNumber mirrors Number(value) || 0 for a SQL row value.
func rowNumber(raw json.RawMessage) float64 {
	if len(raw) == 0 {
		return 0
	}
	var value float64
	if err := json.Unmarshal(raw, &value); err == nil {
		return value
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		parsed, err := strconv.ParseFloat(text, 64)
		if err == nil && !math.IsNaN(parsed) && !math.IsInf(parsed, 0) {
			return parsed
		}
	}
	return 0
}

// alertsWindow sums the window from fromMin to toMin minutes ago. Every column
// is present, 0 with no rows.
func alertsWindow(rows []Minute, fromMin, toMin int) Counts {
	sum := Counts{}
	for _, column := range COLUMNS {
		sum[column.Name] = 0
	}
	for _, minute := range rows {
		if minute.Ago < toMin || minute.Ago >= fromMin {
			continue
		}
		for key, value := range minute.Counts {
			sum[key] = sum[key] + value
		}
	}
	return sum
}

func rulesOn(env *AlertsEnv) []Rule {
	off := map[string]struct{}{}
	offOrder := make([]string, 0)
	for _, id := range strings.Split(env.AlertsOff, ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, seen := off[id]; seen {
			continue
		}
		off[id] = struct{}{}
		offOrder = append(offOrder, id)
	}
	unknown := make([]string, 0)
	for _, id := range offOrder {
		known := false
		for _, rule := range RULES {
			if rule.ID == id {
				known = true
				break
			}
		}
		if !known {
			unknown = append(unknown, id)
		}
	}
	if len(unknown) > 0 {
		env.logger().Printf("connector-wake alerts: ALERTS_OFF names no rule: %s", strings.Join(unknown, ", "))
	}
	rules := make([]Rule, 0, len(RULES))
	for _, rule := range RULES {
		if _, isOff := off[rule.ID]; !isOff {
			rules = append(rules, rule)
		}
	}
	return rules
}

func readFiring(env *AlertsEnv) (Firing, bool) {
	if env.AlertState == nil {
		return nil, false
	}
	raw, ok, err := env.AlertState.Get(stateKey)
	if err != nil || !ok || len(raw) == 0 || string(raw) == "null" {
		return Firing{}, true
	}
	firing := Firing{}
	if err := json.Unmarshal(raw, &firing); err != nil {
		return Firing{}, true
	}
	return firing, true
}

// post reports whether the webhook took it. A rule's FIRING, STILL FIRING or
// RESOLVED is only recorded when it did, so a rejected one is posted again next
// run; probe and read-failure posts are not retried.
func post(ctx context.Context, env *AlertsEnv, text string) bool {
	payload, _ := json.Marshal(map[string]string{
		"text": "[connector-wake " + env.Environment + "] " + text,
	})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, env.AlertWebhookURL, bytes.NewReader(payload))
	if err != nil {
		env.logger().Printf("connector-wake alerts: webhook failed (%s): %s", err.Error(), text)
		return false
	}
	request.Header.Set("content-type", "application/json")
	response, err := env.httpClient().Do(request)
	if err != nil {
		env.logger().Printf("connector-wake alerts: webhook failed (%s): %s", err.Error(), text)
		return false
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return true
	}
	env.logger().Printf("connector-wake alerts: webhook answered %d: %s", response.StatusCode, text)
	return false
}

// OBJECT_PROBE_RETRY_MS: the canary object misses one call now and then, so a
// miss is retried once and pages only if the retry misses too.
const OBJECT_PROBE_RETRY_MS = 10_000

func probeObjectTwice(env *AlertsEnv, base string, wait func(int)) string {
	first := ProbeObject(env, base, env.now)
	if first == "" {
		return ""
	}
	wait(OBJECT_PROBE_RETRY_MS)
	second := ProbeObject(env, base, env.now)
	if second == "" {
		return ""
	}
	return fmt.Sprintf("%s (retried after %d s; first try: %s)", second, OBJECT_PROBE_RETRY_MS/1000, first)
}

func probes(env *AlertsEnv, wait func(int)) []string {
	if env.EdgeProbeURL == "" {
		return nil
	}
	base := strings.TrimRight(env.EdgeProbeURL, "/")
	type result struct {
		text string
	}
	edgeCh := make(chan string, 1)
	objectCh := make(chan string, 1)
	go func() {
		edgeCh <- ProbeUnauthenticatedUpgrade(env, base+connectorcontract.CONNECTOR_WAKE_PATH, "wake", env.now)
	}()
	go func() {
		objectCh <- probeObjectTwice(env, base, wait)
	}()
	var alerts []string
	if edge := <-edgeCh; edge != "" {
		alerts = append(alerts, "FIRING edge-probe: "+edge)
	}
	if object := <-objectCh; object != "" {
		alerts = append(alerts, "FIRING object-probe: "+object)
	}
	return alerts
}

// withCloudflare merges Cloudflare's counts into both windows, anchored to the
// run's schedule like the SQL. Unreadable (or no token): read=false, so
// cloudflare-errors is skipped and keeps its state; a failed read also says so
// hourly.
func withCloudflare(env *AlertsEnv, now, before Counts, atMs time.Time, hourly bool) (bool, string) {
	copied := *env
	if copied.CFScriptName == "" {
		copied.CFScriptName = connectorWakeScriptName
	}
	counts, configured, err := CloudflareErrors(&copied, WINDOW_MIN, LAG_MIN, atMs, CloudflareErrorsOptions{SkipHibernationErrors: true})
	if err != nil {
		if hourly {
			return false, "alerts cannot read Cloudflare analytics: " + err.Error()
		}
		return false, ""
	}
	if !configured {
		return false, ""
	}
	for key, value := range counts[0] {
		now[key] = value
	}
	for key, value := range counts[1] {
		before[key] = value
	}
	return true, ""
}

// Evaluate runs one alerts pass. wait is the object-probe retry wait (tests
// pass one that returns at once).
func Evaluate(ctx context.Context, env *AlertsEnv, scheduledTime int64, wait func(int)) []string {
	if env.AEReadToken == "" || env.AlertWebhookURL == "" {
		env.logger().Printf("connector-wake alerts: secrets not set; skipping")
		return nil
	}
	if wait == nil {
		wait = func(ms int) { time.Sleep(time.Duration(ms) * time.Millisecond) }
	}
	limits := ThresholdsFromEnv(env)
	probeAlerts := probes(env, wait)
	for _, text := range probeAlerts {
		post(ctx, env, text)
	}
	rows, err := analyticsMinutes(ctx, env, 2*WINDOW_MIN+LAG_MIN, scheduledTime/1000)
	if err != nil {
		// Firing state is left as it was, so the next readable run carries on.
		text := "alerts cannot read metrics: " + err.Error()
		post(ctx, env, text)
		return append(probeAlerts, text)
	}
	now := alertsWindow(rows, WINDOW_MIN+LAG_MIN, LAG_MIN)
	before := alertsWindow(rows, 2*WINDOW_MIN+LAG_MIN, WINDOW_MIN+LAG_MIN)
	rules := rulesOn(env)
	hourly := time.UnixMilli(scheduledTime).UTC().Minute() < 5
	cloudflareRead := false
	cloudflareWarning := ""
	for _, rule := range rules {
		if rule.ID == "cloudflare-errors" {
			cloudflareRead, cloudflareWarning = withCloudflare(env, now, before, time.UnixMilli(scheduledTime), hourly)
			break
		}
	}
	fired := []string{}
	if cloudflareWarning != "" {
		fired = append(fired, cloudflareWarning)
		post(ctx, env, cloudflareWarning)
	}
	firing, bound := readFiring(env)
	next := Firing{}
	for _, rule := range rules {
		was, hasWas := firing[rule.ID]
		// No counts to judge it by: it stays as it was.
		if rule.ID == "cloudflare-errors" && !cloudflareRead {
			if hasWas {
				next[rule.ID] = was
			}
			continue
		}
		breaching := false
		if hasWas && rule.Holds != nil {
			breaching = rule.Holds(now, limits)
		} else {
			breaching = rule.Breach(now, limits, before, true)
		}
		text := ""
		accepted := was
		acceptedPresent := hasWas
		rejected := was
		rejectedPresent := hasWas
		if !breaching {
			// A start that was never announced has nothing to resolve.
			if hasWas && was.Notified != 0 {
				text = "RESOLVED " + rule.ID
			}
			acceptedPresent = false
			if !(hasWas && was.Notified != 0) {
				rejectedPresent = false
			}
		} else if !hasWas || was.Notified == 0 {
			text = "FIRING " + rule.ID + ": " + rule.Describe(now, limits)
			since := scheduledTime
			if hasWas {
				since = was.Since
			}
			accepted = FiringEntry{Since: since, Notified: scheduledTime}
			acceptedPresent = true
			// Pending: firing but unannounced, so holds() decides and the next
			// run posts it again.
			rejected = FiringEntry{Since: since, Notified: 0}
			rejectedPresent = true
		} else if scheduledTime-was.Notified >= REPEAT_MS {
			text = "STILL FIRING " + rule.ID + ": " + rule.Describe(now, limits)
			accepted = FiringEntry{Since: was.Since, Notified: scheduledTime}
			acceptedPresent = true
			rejected = was
			rejectedPresent = true
		}
		entry := accepted
		present := acceptedPresent
		if text != "" {
			fired = append(fired, text)
			if !post(ctx, env, text) {
				entry = rejected
				present = rejectedPresent
			}
		}
		if present {
			next[rule.ID] = entry
		}
	}
	if bound && !sameFiring(next, firing) {
		raw, _ := json.Marshal(next)
		_ = env.AlertState.Put(stateKey, raw)
	}
	return append(probeAlerts, fired...)
}

func sameFiring(a, b Firing) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return bytes.Equal(left, right)
}
