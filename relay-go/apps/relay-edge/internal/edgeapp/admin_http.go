package edgeapp

// Admin HTTP dispatch (index.ts handleAdmin / handleAdminCall /
// admin-user-index.ts) and the object health probe.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func handleAdmin(env *Env, writer http.ResponseWriter, request *http.Request, op AdminOp) {
	config, configErr := env.EdgeConfig()
	if request.Method != http.MethodPost || configErr != nil || config.Backend != backendObject {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	declared := request.ContentLength
	hasDeclared := declared >= 0
	if rawHeader := request.Header.Get("content-length"); rawHeader != "" {
		if parsed, err := strconv.ParseInt(rawHeader, 10, 64); err == nil {
			declared = parsed
			hasDeclared = true
		} else {
			hasDeclared = false
		}
	}
	raw, _ := io.ReadAll(io.LimitReader(request.Body, adminBodyMax+1))
	verified := verifyAdminRequest(env, request.Header.Get("authorization"), declared, hasDeclared, raw, op)
	if verified == nil {
		metric(env, metricAdmin, 1, string(op)+":"+strconv.Itoa(http.StatusUnauthorized), nil, "", requestPlace(env, nil))
		writer.WriteHeader(http.StatusUnauthorized)
		return
	}
	if verified.Replay == nil {
		metric(env, metricAdminNoJti, 1, string(op), nil, "", requestPlace(env, nil))
	}
	status, payload := runAdminCall(env, op, verified)
	label := strconv.Itoa(status)
	if status == http.StatusOK || status == http.StatusConflict {
		if outcome := payloadOutcome(payload); outcome != "" {
			label = outcome
		}
	}
	metric(env, metricAdmin, 1, string(op)+":"+label, nil, "", requestPlace(env, nil))
	if payload == nil {
		writer.WriteHeader(status)
		return
	}
	writeJSON(writer, status, payload)
}

func runAdminCall(env *Env, op AdminOp, verified *VerifiedAdmin) (int, any) {
	if isUserIndexOp(op) {
		return handleUserIndexAdmin(env, op, verified)
	}
	raw := jsonBody(verified.Body)
	switch op {
	case AdminAssign:
		body, err := parseAssignBody(raw)
		if err != nil {
			return http.StatusBadRequest, nil
		}
		result, err := env.Objects.Host(body.RelayHostID).AdminAssign(body, verified.Replay)
		if err != nil {
			return http.StatusConflict, map[string]any{"error": err.Error()}
		}
		if assignResult, ok := result.(AssignResult); ok {
			status := http.StatusConflict
			if assignResult.Outcome == "applied" || assignResult.Outcome == "unchanged" {
				status = http.StatusOK
			}
			return status, assignResult
		}
		return http.StatusConflict, result
	case AdminExport:
		relayHostID, err := parseExportBody(raw)
		if err != nil {
			return http.StatusBadRequest, nil
		}
		result := env.Objects.Host(relayHostID).AdminExport(verified.Replay)
		status := http.StatusConflict
		if exported, ok := result.(ExportResult); ok && exported.Outcome == "exported" {
			status = http.StatusOK
		}
		return status, result
	case AdminDrain:
		relayHostID, err := parseExportBody(raw)
		if err != nil {
			return http.StatusBadRequest, nil
		}
		result := env.Objects.Host(relayHostID).AdminDrain(verified.Replay)
		if refusal, ok := result.(ReplayRefusal); ok && (refusal.Outcome == "replay" || refusal.Outcome == "jti_full") {
			return http.StatusConflict, result
		}
		return http.StatusOK, result
	case AdminVerify:
		body, err := parseVerifyBody(raw)
		if err != nil {
			return http.StatusBadRequest, nil
		}
		result, err := env.Objects.Host(body.RelayHostID).AdminVerify(body, verified.Replay)
		if err != nil {
			return http.StatusConflict, map[string]any{"error": err.Error()}
		}
		if refusal, ok := result.(ReplayRefusal); ok && (refusal.Outcome == "replay" || refusal.Outcome == "jti_full") {
			return http.StatusConflict, result
		}
		return http.StatusOK, result
	case AdminErase:
		userID, relayHostID, err := parseEraseBody(raw)
		if err != nil {
			return http.StatusBadRequest, nil
		}
		result := env.Objects.Host(relayHostID).AdminErase(userID, verified.Replay)
		status := http.StatusConflict
		if erased, ok := result.(map[string]any); ok && erased["outcome"] == "erased" {
			status = http.StatusOK
		}
		if refusal, ok := result.(ReplayRefusal); ok && refusal.Outcome == "erased" {
			status = http.StatusOK
		}
		return status, result
	}
	return http.StatusNotFound, nil
}

func handleUserIndexAdmin(env *Env, op AdminOp, verified *VerifiedAdmin) (int, any) {
	if env.DisableUserHosts || env.Objects == nil {
		return http.StatusNotFound, nil
	}
	raw := jsonBody(verified.Body)
	if op == AdminIndexHost {
		userID, relayHostID, err := parseIndexHostBody(raw)
		if err != nil {
			return http.StatusBadRequest, nil
		}
		result := env.Objects.UserHosts(userID).AdminIndex(relayHostID, verified.Replay)
		if refusal, ok := result.(ReplayRefusal); ok && (refusal.Outcome == "replay" || refusal.Outcome == "jti_full") {
			return http.StatusConflict, refusal
		}
		return http.StatusOK, result
	}
	userID, err := parseUserBody(raw)
	if err != nil {
		return http.StatusBadRequest, nil
	}
	index := env.Objects.UserHosts(userID)
	if op == AdminListHosts {
		result := index.AdminList(verified.Replay)
		if refusal, ok := result.(ReplayRefusal); ok {
			return http.StatusConflict, refusal
		}
		if listed, ok := result.(map[string]any); ok {
			return http.StatusOK, map[string]any{"relayHostIds": listed["relayHostIds"]}
		}
		return http.StatusConflict, result
	}
	result := index.AdminErase(verified.Replay)
	if refusal, ok := result.(ReplayRefusal); ok && (refusal.Outcome == "replay" || refusal.Outcome == "jti_full") {
		return http.StatusConflict, refusal
	}
	return http.StatusOK, result
}

func payloadOutcome(payload any) string {
	if payload == nil {
		return ""
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	var object map[string]any
	if err := json.Unmarshal(encoded, &object); err != nil {
		return ""
	}
	outcome, _ := object["outcome"].(string)
	return outcome
}

// handleObjectHealth is GET /__health/object.
func handleObjectHealth(env *Env, writer http.ResponseWriter, request *http.Request, headers map[string]string) {
	if request.Method != http.MethodGet {
		writer.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !admitPreAuth(env, request, headers, "health", nil) {
		writer.WriteHeader(http.StatusTooManyRequests)
		return
	}
	ok := canaryAnswers(env)
	writer.Header().Set("cache-control", "no-store")
	writeJSON(writer, map[bool]int{true: http.StatusOK, false: http.StatusServiceUnavailable}[ok], map[string]any{"ok": ok})
}

const (
	HEALTH_CANARY_OBJECT     = "health:canary"
	OBJECT_HEALTH_TIMEOUT_MS = 3_000
)

func canaryAnswers(env *Env) bool {
	result := make(chan bool, 1)
	go func() {
		defer func() {
			if recover() != nil {
				result <- false
			}
		}()
		result <- env.Objects.Host(HEALTH_CANARY_OBJECT).HealthCheck() == nil
	}()
	select {
	case ok := <-result:
		return ok
	case <-time.After(OBJECT_HEALTH_TIMEOUT_MS * time.Millisecond):
		return false
	}
}

// notOnEdge is a phone answer from the Worker without touching object storage.
func notOnEdge(writer http.ResponseWriter, request *http.Request) {
	socket, ok := upgradeRequest(writer, request)
	if !ok {
		return
	}
	go func() {
		_ = socket.conn.SetReadDeadline(time.Now().Add(time.Duration(relaycontract.RELAY_PROTOCOL_LIMITS.FirstFrameDeadlineMs) * time.Millisecond))
		_, _, err := socket.conn.ReadMessage()
		if err != nil {
			socket.close(int(relaycontract.RelayCloseCodeBadOuterCredential), "first frame timeout")
			return
		}
		_ = socket.conn.SetReadDeadline(time.Time{})
		socket.sendJSON(map[string]any{"type": "relay-hello", "ok": false, "code": int(relaycontract.RelayCloseCodeWrongCell)})
		socket.close(int(relaycontract.RelayCloseCodeWrongCell), "host not on this cell")
	}()
}

var errDirectorBodyTooLarge = errors.New("request_too_large")
