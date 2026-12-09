package edgeapp

// Port of cloud/apps/relay-edge/src/index.ts: the stateless router, pre-auth
// admission, signed ingress handling, JWT verification, admin ops, director
// endpoints, health and spike routes.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// EdgeHandler is the Worker's fetch entry point.
type EdgeHandler struct{ Env *Env }

var (
	adminPathPattern   = regexp.MustCompile(`^/__admin/(assign|export|erase|drain|verify|list-hosts|index-host|erase-user-index)$`)
	connectPathPattern = regexp.MustCompile(`^/v1/connect/([^/]+)$`)
	dataPathPattern    = regexp.MustCompile(`^/v1/host/data/([^/]+)$`)
	abortPathPattern   = regexp.MustCompile(`^/__spike/abort/([^/]+)$`)
	abortSplicePattern = regexp.MustCompile(`^/__spike/abort-splice/([^/]+)$`)
	spikeHostPattern   = regexp.MustCompile(`^/__spike/host/([A-Za-z0-9_-]{16})$`)
)

func (e *EdgeHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	env := e.Env
	config, err := env.EdgeConfig()
	if err != nil {
		writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	path := request.URL.EscapedPath()
	if path == "/health" {
		writer.Header().Set("content-type", "application/json")
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write([]byte(`{"ok":true,"connectionCapacityProtocol":2}`))
		return
	}
	if request.URL.RawQuery != "" {
		reject(writer, http.StatusBadRequest, 0)
		return
	}
	headers := headerMap(request)
	origin := requestOrigin(request)
	if path == "/__health/object" {
		handleObjectHealth(env, writer, request, headers)
		return
	}
	if match := adminPathPattern.FindStringSubmatch(path); match != nil {
		handleAdmin(env, writer, request, AdminOp(match[1]))
		return
	}
	// A trusted ingress hop stands in for the Worker's own URL and the caller's
	// address; anything else is treated as direct.
	ingress := readIngress(config, headers)
	if ingress == nil && fromTokenSource(config, headers) {
		metric(env, metricIngressRejected, 1, "", nil, "", requestPlace(env, nil))
		reject(writer, http.StatusForbidden, 0)
		return
	}
	if ingress == nil && headers[relaycontract.INGRESS_HEADER] != "" {
		metric(env, metricIngressRefused, 1, "", nil, "", requestPlace(env, nil))
	}
	if directorContext := directorFor(env, path, ingress, request); directorContext != nil {
		handleDirector(writer, request, directorContext)
		return
	}
	if match := abortPathPattern.FindStringSubmatch(path); match != nil && env.SpikeAdmin == "1" {
		env.Objects.Host(match[1]).Reset()
		reject(writer, http.StatusNotFound, 0)
		return
	}
	if match := abortSplicePattern.FindStringSubmatch(path); match != nil && env.SpikeAdmin == "1" {
		connID, err := urlPathUnescape(match[1])
		if err != nil {
			reject(writer, http.StatusTooManyRequests, 0)
			return
		}
		parsed, ok := parseConnID(connID)
		if !ok {
			reject(writer, http.StatusTooManyRequests, 0)
			return
		}
		env.Objects.Splice(parsed.Object).resetForSpike()
		reject(writer, http.StatusNotFound, 0)
		return
	}
	if env.SpikeDebug == "1" {
		if path == "/__spike/info" {
			version := env.EdgeVersion
			if version == "" {
				version = "dev"
			}
			writeJSON(writer, http.StatusOK, map[string]any{"colo": "local", "country": nil, "version": version, "now": nowMs()})
			return
		}
		if path == "/__spike/db" && env.Hyperdrive != "" {
			ms := make([]int64, 0, 6)
			for range 6 {
				started := nowMs()
				db, err := OpenPostgresDatabase(context.Background(), env.Hyperdrive)
				if err != nil {
					ms = append(ms, -1)
					continue
				}
				_, queryErr := db.Query(context.Background(), "SELECT 1", nil)
				_ = db.Close()
				if queryErr != nil {
					ms = append(ms, -1)
				} else {
					ms = append(ms, nowMs()-started)
				}
			}
			writeJSON(writer, http.StatusOK, map[string]any{"colo": "local", "ms": ms})
			return
		}
		if match := spikeHostPattern.FindStringSubmatch(path); match != nil {
			writeJSON(writer, http.StatusOK, env.Objects.Host(match[1]).Info())
			return
		}
	}
	isUpgrade := strings.EqualFold(headers["upgrade"], "websocket")
	place := requestPlace(env, ingress)
	edgeOrigin := origin
	if ingress != nil {
		edgeOrigin = ingress.Origin
	}

	if path == "/v1/host/control" {
		if !isUpgrade {
			reject(writer, http.StatusUpgradeRequired, 0)
			return
		}
		token, hasToken := ReadBearer(headers["authorization"])
		var verified RelayJwtResult
		if hasToken {
			verified = VerifyRelayJWT(env, token)
		}
		if !verified.OK {
			if verified.Reason == "keys_unavailable" {
				metric(env, metricControlUpgrade, 1, "keys_unavailable", nil, "", place)
				reject(writer, http.StatusServiceUnavailable, 5)
				return
			}
			reject(writer, http.StatusUnauthorized, 0)
			return
		}
		env.Objects.Host(verified.Claims.RelayHostID).HandleControl(writer, request, verified.Claims, edgeOrigin, place)
		return
	}

	if match := connectPathPattern.FindStringSubmatch(path); match != nil {
		if !admitPreAuth(env, request, headers, "phone", ingress) {
			reject(writer, http.StatusTooManyRequests, 0)
			return
		}
		if !isUpgrade {
			reject(writer, http.StatusUpgradeRequired, 0)
			return
		}
		relayHostID := match[1]
		if !HOST_ID.MatchString(relayHostID) {
			reject(writer, http.StatusTooManyRequests, 0)
			return
		}
		host := env.Objects.Host(relayHostID)
		connID, ok := host.AllocateConnID(relayHostID)
		if !ok {
			metric(env, metricNotOnEdge, 1, "", nil, "", place)
			env.Objects.DiscardHostIfEmpty(relayHostID)
			notOnEdge(writer, request)
			return
		}
		parsed, valid := parseConnID(connID)
		if !valid {
			reject(writer, http.StatusTooManyRequests, 0)
			return
		}
		env.Objects.Splice(parsed.Object).HandleUpgrade(writer, request, "phone", connID, place)
		return
	}

	if match := dataPathPattern.FindStringSubmatch(path); match != nil {
		if !admitPreAuth(env, request, headers, "data", ingress) {
			reject(writer, http.StatusTooManyRequests, 0)
			return
		}
		if !isUpgrade {
			reject(writer, http.StatusUpgradeRequired, 0)
			return
		}
		connID, err := urlPathUnescape(match[1])
		if err != nil {
			reject(writer, http.StatusTooManyRequests, 0)
			return
		}
		parsed, ok := parseConnID(connID)
		if !ok {
			reject(writer, http.StatusTooManyRequests, 0)
			return
		}
		env.Objects.Splice(parsed.Object).HandleUpgrade(writer, request, "data", connID, place)
		return
	}
	reject(writer, http.StatusNotFound, 0)
}

func (s *SpliceRelay) resetForSpike() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetLocked()
}

func headerMap(request *http.Request) map[string]string {
	out := make(map[string]string, len(request.Header)+2)
	for name, values := range request.Header {
		if len(values) > 0 {
			out[strings.ToLower(name)] = values[0]
		}
	}
	if _, ok := out["cf-connecting-ip"]; !ok {
		// Local runs have no Cloudflare header; the request address stands in.
		host := request.RemoteAddr
		if index := strings.LastIndex(host, ":"); index >= 0 {
			host = host[:index]
		}
		out["cf-connecting-ip"] = host
	}
	return out
}

func requestOrigin(request *http.Request) string {
	scheme := "http"
	if request.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + request.Host
}

func reject(writer http.ResponseWriter, status int, retryAfter int) {
	if retryAfter != 0 {
		writer.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	}
	writer.WriteHeader(status)
}

func writeJSON(writer http.ResponseWriter, status int, payload any) {
	encoded, _ := json.Marshal(payload)
	writer.Header().Set("content-type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(encoded)
}

func admitPreAuth(env *Env, request *http.Request, headers map[string]string, kind string, ingress *Ingress) bool {
	if env.Limiter == nil {
		return true
	}
	allowed := true
	func() {
		defer func() { _ = recover() }()
		allowed = env.Limiter.Limit(kind + ":" + sourceKey(headers, ingress))
	}()
	if !allowed {
		metric(env, metricPreauthLimited, 1, kind, nil, "", requestPlace(env, ingress))
	}
	return allowed
}

func urlPathUnescape(value string) (string, error) {
	// net/url already decoded Path; EscapedPath keeps escapes, so decode once.
	decoded, err := url.PathUnescape(value)
	if err != nil {
		return "", err
	}
	return decoded, nil
}
