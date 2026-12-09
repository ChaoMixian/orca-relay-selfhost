package edgeapp

// Port of cloud/apps/relay-edge/src/metrics.ts.

import (
	"math/rand/v2"
	"time"
)

// MetricEvent names mirror MetricEvent.
const (
	metricControlActive    = "control_active"
	metricControlClose     = "control_close"
	metricPhoneOpen        = "phone_open"
	metricPhoneClose       = "phone_close"
	metricAlarmLag         = "alarm_lag_ms"
	metricPongRTT          = "pong_rtt_ms"
	metricSpliceBytes      = "splice_bytes"
	metricRefuse           = "refuse"
	metricDBOp             = "db_op"
	metricSweep            = "sweep"
	metricUserIndex        = "user_index"
	metricAdmin            = "admin"
	metricAdminNoJti       = "admin_no_jti"
	metricAuthRefresh      = "auth_refresh"
	metricControlUpgrade   = "control_upgrade"
	metricAuthExpiredClose = "auth_expired_close"
	metricSilenceClose     = "silence_close"
	metricReconnectGap     = "reconnect_gap"
	metricPreauthLimited   = "preauth_limited"
	metricNotOnEdge        = "not_on_edge"
	metricIngressRefused   = "ingress_refused"
	metricIngressRejected  = "ingress_rejected"
	metricIngressConfig    = "ingress_config_invalid"
	metricDirector         = "director"
)

const heartbeatFactor = 10

// metric writes one Analytics Engine data point. A nil sink is a no-op.
func metric(env *Env, event string, value float64, label string, extra []float64, reason, place string) {
	heartbeat := event == metricAlarmLag || event == metricPongRTT
	if heartbeat && rand.Float64() >= 1.0/heartbeatFactor {
		return
	}
	if env.Metrics == nil {
		return
	}
	defer func() { _ = recover() }()
	version := env.EdgeVersion
	if version == "" {
		version = "dev"
	}
	doubles := make([]float64, 0, len(extra)+2)
	doubles = append(doubles, value)
	doubles = append(doubles, extra...)
	if heartbeat {
		doubles = append(doubles, heartbeatFactor)
	}
	env.Metrics.WriteDataPoint([]string{event}, []string{event, label, version, reason, place}, doubles)
}

// requestPlace mirrors requestPlace for a Worker request. In-process there is
// no request.cf, so the platform portion is 'local'; a verified ingress appends
// its name (and the country is carried on Ingress.Country for the director).
func requestPlace(env *Env, ingress *Ingress) string {
	_ = env
	return localRequestPlace(ingress)
}

func nowMs() int64 { return time.Now().UnixMilli() }
