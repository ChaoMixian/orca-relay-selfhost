package main

// Port of cloud/apps/connector-wake/src/metrics.ts.
//
// Workers Analytics Engine is replaced by the MetricsSink interface. Without
// a sink (local dev) this is a no-op. Counts only: never host ids.

import "net/http"

// MetricEvent is one Analytics Engine event name.
type MetricEvent string

const (
	// SocketOpen: label "new" | "replaced" (an older socket for the host was
	// closed 4409).
	SocketOpen MetricEvent = "socket_open"
	// SocketClose: label = close code the desktop or runtime gave.
	SocketClose MetricEvent = "socket_close"
	// ReconnectGap: desktop-reported gap since its previous socket closed,
	// value = ms.
	ReconnectGap MetricEvent = "reconnect_gap"
	// Refuse: every refusal the Worker or object sends: label "<status or
	// code>", reason "token" | "country" | "shape" | "frame"; a token
	// refusal's detail is the check that failed.
	Refuse MetricEvent = "refuse"
	// Upgrade answered 503: label "keys_unavailable" | "object_unavailable".
	Upgrade MetricEvent = "upgrade"
	// PreAuthLimited: pre-auth request refused by the per-source limiter:
	// label "wake" | "health".
	PreAuthLimited MetricEvent = "preauth_limited"
	// Admin: POST /__admin/wake: label "<status>"; value = hosts in the batch.
	Admin MetricEvent = "admin"
	// Wake: per-host wake outcome, label "delivered" | "no_socket" | "error";
	// value = count in one batch.
	Wake MetricEvent = "wake"
)

// MetricsDataPoint mirrors an Analytics Engine data point.
type MetricsDataPoint struct {
	Indexes []string
	Blobs   []string
	Doubles []float64
}

// MetricsSink receives analytics points.
type MetricsSink interface {
	WriteDataPoint(MetricsDataPoint)
}

// Metric writes one point. It never affects the wake path.
func Metric(env *Env, event MetricEvent, value float64, label string, extra []float64, reason, place, detail string) {
	if env.Metrics == nil {
		return
	}
	version := env.EdgeVersion
	if version == "" {
		version = "dev"
	}
	doubles := make([]float64, 0, 1+len(extra))
	doubles = append(doubles, value)
	doubles = append(doubles, extra...)
	env.Metrics.WriteDataPoint(MetricsDataPoint{
		Indexes: []string{string(event)},
		Blobs:   []string{string(event), label, version, reason, place, detail},
		Doubles: doubles,
	})
}

// RequestPlace is the client's "<continent>/<colo>" (e.g. "AS/HKG"). A
// self-hosted Worker has no request.cf, so the ingress may pass the values in
// CF-IPContinent and CF-Cola; otherwise the place is "local", as in local dev.
func RequestPlace(request *http.Request) string {
	continent := request.Header.Get("CF-IPContinent")
	colo := request.Header.Get("CF-Cola")
	if continent == "" && colo == "" {
		return "local"
	}
	if continent == "" {
		continent = "?"
	}
	if colo == "" {
		colo = "?"
	}
	return continent + "/" + colo
}

// requestCountry is request.cf.country, passed by the ingress.
func requestCountry(request *http.Request) string {
	return request.Header.Get("CF-IPCountry")
}
