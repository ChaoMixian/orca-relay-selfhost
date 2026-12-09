package main

// Port of cloud/apps/connector-wake/src/index.ts.
//
// Connector wake Worker: a stateless router in front of one ConnectorHost
// object per host.
//   GET  /v1/connector/wake  desktop upgrade (wake token, checked here only)
//   POST /__admin/wake       connector publisher (admin.go); optional kind picks the frame
//   GET  /__health/object    alerts deep probe (health.go)

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/connector-contract"
)

// WAKE_FANOUT is how many objects one admin wake calls at once.
const WAKE_FANOUT = 50

// GAP_MAX_MS: a gap longer than this is reported as this (a desktop asleep for
// days is not a reconnect gap).
const GAP_MAX_MS = 7 * 24 * 60 * 60 * 1000

var internalHeaderPrefixes = []string{"x-edge-", "x-wake-"}

var gapPattern = regexp.MustCompile(`^\d{1,16}$`)
var spikePattern = regexp.MustCompile(`^/__spike/object/([^/]+)$`)

// Worker is the stateless router.
type Worker struct {
	Env   *Env
	Hosts HostRegistry
}

// NewWorker builds a Worker, defaulting to in-process actors.
func NewWorker(env *Env) *Worker {
	registry := env.Hosts
	if registry == nil {
		registry = NewActorRegistry(env)
	}
	return &Worker{Env: env, Hosts: registry}
}

func reject(w http.ResponseWriter, status int, retryAfter int) {
	if retryAfter != 0 {
		w.Header().Set("retry-after", strconv.Itoa(retryAfter))
	}
	w.WriteHeader(status)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (worker *Worker) routeLabel(request *http.Request) string {
	switch request.URL.Path {
	case "/health", "/__health/object", connectorcontract.CONNECTOR_WAKE_ADMIN_PATH, connectorcontract.CONNECTOR_WAKE_PATH:
		return request.URL.Path
	default:
		return "other"
	}
}

// ServeHTTP implements the Worker's fetch.
func (worker *Worker) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	err := func() (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = fmt.Errorf("%v", recovered)
			}
		}()
		return worker.route(w, request)
	}()
	if err != nil {
		// Logged first so Workers Logs keeps the reason. A fixed route label,
		// never the path (it can carry ids) or the query.
		payload, _ := json.Marshal(map[string]string{
			"route":   worker.routeLabel(request),
			"place":   RequestPlace(request),
			"message": err.Error(),
		})
		worker.Env.logger().Printf("connector-wake: request threw %s", payload)
		w.WriteHeader(http.StatusInternalServerError)
	}
}

func (worker *Worker) route(w http.ResponseWriter, request *http.Request) error {
	env := worker.Env
	config, err := env.WakeConfigOf()
	if err != nil {
		return err
	}
	if request.URL.Path == "/health" {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return nil
	}
	if request.URL.RawQuery != "" {
		reject(w, http.StatusBadRequest, 0)
		return nil
	}
	switch request.URL.Path {
	case "/__health/object":
		ObjectHealth(env, worker.Hosts, w, request)
		return nil
	case connectorcontract.CONNECTOR_WAKE_ADMIN_PATH:
		worker.handleAdminWake(w, request)
		return nil
	case connectorcontract.CONNECTOR_WAKE_PATH:
		worker.handleUpgrade(w, request, config)
		return nil
	}
	if env.SpikeDebug == "1" {
		if match := spikePattern.FindStringSubmatch(request.URL.Path); match != nil {
			hostID, decodeErr := url.PathUnescape(match[1])
			if decodeErr != nil {
				hostID = ""
			}
			if !IsHostID(hostID) {
				reject(w, http.StatusBadRequest, 0)
				return nil
			}
			place := worker.Hosts.Get(HostObjectName(hostID)).SpikePlace(request.Context())
			colo := any(nil)
			if place.Colo != nil {
				colo = *place.Colo
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"worker":  RequestPlace(request),
				"colo":    colo,
				"sockets": place.Sockets,
			})
			return nil
		}
	}
	reject(w, http.StatusNotFound, 0)
	return nil
}

func (worker *Worker) handleUpgrade(w http.ResponseWriter, request *http.Request, config *WakeConfig) {
	env := worker.Env
	place := RequestPlace(request)
	if !AdmitPreAuth(env, request, "wake") {
		reject(w, http.StatusTooManyRequests, 0)
		return
	}
	if request.Method != http.MethodGet || !strings.EqualFold(request.Header.Get("upgrade"), "websocket") {
		reject(w, http.StatusUpgradeRequired, 0)
		return
	}
	from := requestCountry(request)
	if from != "" {
		if _, refused := config.RefuseCountries[strings.ToUpper(from)]; refused {
			Metric(env, Refuse, 1, strconv.Itoa(connectorcontract.CONNECTOR_WAKE_CLOSE_CODE.COUNTRY_REFUSED), nil, "country", place, "")
			CloseSocket(w, request, connectorcontract.CONNECTOR_WAKE_CLOSE_CODE.COUNTRY_REFUSED, "country refused")
			return
		}
	}
	token := ReadBearer(request.Header.Get("authorization"))
	verified := WakeTokenResult{Reason: "invalid", Code: WakeRefuseMissing}
	if token != "" {
		verified = VerifyWakeToken(env, token)
	}
	if !verified.OK {
		if verified.Reason == "keys_unavailable" {
			Metric(env, Upgrade, 1, "keys_unavailable", nil, "", place, "")
			reject(w, http.StatusServiceUnavailable, 5)
			return
		}
		// detail: which check failed (jwt.ts WAKE_REFUSE_CODES), never token
		// contents or ids.
		Metric(env, Refuse, 1, "401", nil, "token", place, string(verified.Code))
		reject(w, http.StatusUnauthorized, 0)
		return
	}
	gapHeader := request.Header.Get(connectorcontract.CONNECTOR_WAKE_GAP_HEADER)
	if gapPattern.MatchString(gapHeader) {
		gap, err := strconv.ParseInt(gapHeader, 10, 64)
		if err == nil && gap >= 0 && gap <= 9007199254740991 {
			reported := gap
			if reported > GAP_MAX_MS {
				reported = GAP_MAX_MS
			}
			Metric(env, ReconnectGap, float64(reported), "", nil, "", place, "")
		}
	}
	for name := range request.Header {
		lower := strings.ToLower(name)
		internal := lower == "authorization"
		for _, prefix := range internalHeaderPrefixes {
			if strings.HasPrefix(lower, prefix) {
				internal = true
				break
			}
		}
		if internal {
			request.Header.Del(name)
		}
	}
	request.Header.Set(HOST_ID_HEADER, verified.HostID)
	request.Header.Set(PLACE_HEADER, place)
	host := worker.Hosts.Get(HostObjectName(verified.HostID))
	if err := host.ServeUpgrade(w, request); err != nil {
		var retryable, overloaded bool
		var flagged interface {
			Retryable() bool
			Overloaded() bool
		}
		if errors.As(err, &flagged) {
			retryable = flagged.Retryable()
			overloaded = flagged.Overloaded()
		}
		payload, _ := json.Marshal(map[string]any{
			"message":    err.Error(),
			"retryable":  retryable,
			"overloaded": overloaded,
			"place":      place,
		})
		env.logger().Printf("connector-wake: object forward failed %s", payload)
		Metric(env, Upgrade, 1, "object_unavailable", nil, "", place, "")
		reject(w, http.StatusServiceUnavailable, forwardRetryAfter(env))
	}
}

// FORWARD_RETRY_AFTER_MIN_S / MAX_S: seconds, spread because the desktop waits
// exactly Retry-After (no jitter of its own), and a colo's whole set of
// desktops fails together.
const (
	FORWARD_RETRY_AFTER_MIN_S = 5
	FORWARD_RETRY_AFTER_MAX_S = 30
)

func forwardRetryAfter(env *Env) int {
	var buf [8]byte
	if _, err := io.ReadFull(env.rand(), buf[:]); err != nil {
		return FORWARD_RETRY_AFTER_MIN_S
	}
	n := binary.LittleEndian.Uint64(buf[:])
	span := FORWARD_RETRY_AFTER_MAX_S - FORWARD_RETRY_AFTER_MIN_S + 1
	return FORWARD_RETRY_AFTER_MIN_S + int(n%uint64(span))
}

func (worker *Worker) wakeAll(hosts []string, kind connectorcontract.ConnectorWakeKind) connectorcontract.ConnectorWakeAdminResponse {
	unique := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, hostID := range hosts {
		if _, ok := seen[hostID]; ok {
			continue
		}
		seen[hostID] = struct{}{}
		unique = append(unique, hostID)
	}
	counts := connectorcontract.ConnectorWakeAdminResponse{}
	var mu sync.Mutex
	var next int
	workerCount := WAKE_FANOUT
	if len(unique) < workerCount {
		workerCount = len(unique)
	}
	var wg sync.WaitGroup
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				if next >= len(unique) {
					mu.Unlock()
					return
				}
				index := next
				next++
				mu.Unlock()
				result := func() (result WakeResult) {
					defer func() {
						if recover() != nil {
							result = WakeError
						}
					}()
					return worker.Hosts.Get(HostObjectName(unique[index])).Wake(kind)
				}()
				mu.Lock()
				switch result {
				case WakeDelivered:
					counts.Delivered++
				case WakeNoSocket:
					counts.NoSocket++
				default:
					counts.Error++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return counts
}

func (worker *Worker) handleAdminWake(w http.ResponseWriter, request *http.Request) {
	env := worker.Env
	if request.Method != http.MethodPost {
		reject(w, http.StatusMethodNotAllowed, 0)
		return
	}
	place := RequestPlace(request)
	verified, ok := VerifyAdminRequest(env, request, AdminWakeOp)
	if !ok {
		Metric(env, Admin, 1, "401", nil, "", place, "")
		reject(w, http.StatusUnauthorized, 0)
		return
	}
	body, err := connectorcontract.ParseConnectorWakeAdminRequest(verified.Body)
	if err != nil {
		Metric(env, Admin, 1, "400", nil, "", place, "")
		reject(w, http.StatusBadRequest, 0)
		return
	}
	counts := worker.wakeAll(body.Hosts, body.Kind)
	Metric(env, Admin, float64(len(body.Hosts)), "200", nil, "", place, "")
	if counts.Delivered != 0 {
		Metric(env, Wake, float64(counts.Delivered), "delivered", nil, "", place, "")
	}
	if counts.NoSocket != 0 {
		Metric(env, Wake, float64(counts.NoSocket), "no_socket", nil, "", place, "")
	}
	if counts.Error != 0 {
		Metric(env, Wake, float64(counts.Error), "error", nil, "", place, "")
	}
	writeJSON(w, http.StatusOK, counts)
}
