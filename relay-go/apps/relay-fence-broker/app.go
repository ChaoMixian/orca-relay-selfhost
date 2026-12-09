package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

var (
	operationIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
	hexDigestPattern   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	objectGenPattern   = regexp.MustCompile(`^[1-9][0-9]{0,30}$`)
	uuidPattern        = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// ExpectedLease is the request's expected lease record.
type ExpectedLease struct {
	Generation    string `json:"generation"`
	OperationID   string `json:"operationId"`
	RequestDigest string `json:"requestDigest"`
}

// SupersessionRequest is a /v1/supersede-target body.
type SupersessionRequest struct {
	V                      int                     `json:"v"`
	OperationID            string                  `json:"operationId"`
	FenceCommit            string                  `json:"fenceCommit"`
	CompletedFenceRecovery *CompletedFenceRecovery `json:"completedFenceRecovery,omitempty"`
	ExpectedLease          *ExpectedLease          `json:"expectedLease,omitempty"`
	Confirmation           string                  `json:"confirmation"`
}

// SourceFenceRequest is a /v1/fence-source body.
type SourceFenceRequest struct {
	V             int            `json:"v"`
	OperationID   string         `json:"operationId"`
	FenceCommit   string         `json:"fenceCommit"`
	TargetCellIDs []string       `json:"targetCellIds"`
	ExpectedLease *ExpectedLease `json:"expectedLease,omitempty"`
	Confirmation  string         `json:"confirmation"`
}

// AppDependencies overrides the production lease and operation runners.
type AppDependencies struct {
	Lease       MutationLeaseStore
	Supersede   func(Config, *CompletedFenceRecovery) error
	FenceSource func(Config, []string) error
}

// App is the fence broker HTTP application.
type App struct {
	config      Config
	lease       MutationLeaseStore
	supersede   func(Config, *CompletedFenceRecovery) error
	fenceSource func(Config, []string) error
}

// NewApp builds the production application.
func NewApp(config Config) *App {
	return NewAppWithDependencies(config, nil)
}

// NewAppWithDependencies builds the application with optional overrides.
func NewAppWithDependencies(config Config, dependencies *AppDependencies) *App {
	app := &App{config: config}
	if dependencies != nil {
		app.lease = dependencies.Lease
		app.supersede = dependencies.Supersede
		app.fenceSource = dependencies.FenceSource
	}
	if app.lease == nil {
		app.lease = NewGoogleStorageMutationLease(config.StateBucket, config.LeaseObject, config.ImageCommit)
	}
	runner := defaultRunner()
	if app.supersede == nil {
		app.supersede = runner.RunTargetSupersession
	}
	if app.fenceSource == nil {
		app.fenceSource = runner.RunSourceFence
	}
	return app
}

func normalizePath(path string) string {
	if len(path) > 1 && strings.HasSuffix(path, "/") {
		return path[:len(path)-1]
	}
	return path
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := normalizePath(r.URL.Path)
	switch {
	case path == "/healthz" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, struct {
			OK          bool   `json:"ok"`
			FenceCommit string `json:"fenceCommit"`
		}{true, a.config.ImageCommit})
	case path == "/v1/supersede-target" && r.Method == http.MethodPost:
		a.handleSupersede(w, r)
	case path == "/v1/fence-source" && r.Method == http.MethodPost:
		a.handleFenceSource(w, r)
	default:
		w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("404 Not Found"))
	}
}

func (a *App) handleSupersede(w http.ResponseWriter, r *http.Request) {
	parsed, ok := parseSupersessionRequest(readBody(r))
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if parsed.FenceCommit != a.config.ImageCommit {
		writeError(w, http.StatusConflict, "fence_commit_mismatch")
		return
	}
	requestJSON, err := marshalJSON(parsed)
	if err != nil {
		a.fail(w, err)
		return
	}
	lease, err := a.lease.Acquire(parsed.OperationID, requestJSON, parsed.ExpectedLease)
	if err != nil {
		if errors.Is(err, ErrMutationLeaseConflict) {
			writeError(w, http.StatusConflict, "mutation_lease_conflict")
			return
		}
		a.fail(w, err)
		return
	}
	if err := a.supersede(a.config, parsed.CompletedFenceRecovery); err != nil {
		a.fail(w, err)
		return
	}
	if err := a.lease.Release(lease); err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		OK          bool   `json:"ok"`
		OperationID string `json:"operationId"`
		FenceCommit string `json:"fenceCommit"`
	}{true, parsed.OperationID, a.config.ImageCommit})
}

func (a *App) handleFenceSource(w http.ResponseWriter, r *http.Request) {
	parsed, ok := parseSourceFenceRequest(readBody(r))
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	for _, cell := range parsed.TargetCellIDs {
		if cell == a.config.SourceCellID {
			writeError(w, http.StatusBadRequest, "invalid_request")
			return
		}
	}
	if parsed.FenceCommit != a.config.ImageCommit {
		writeError(w, http.StatusConflict, "fence_commit_mismatch")
		return
	}
	requestJSON, err := marshalJSON(parsed)
	if err != nil {
		a.fail(w, err)
		return
	}
	lease, err := a.lease.Acquire(parsed.OperationID, requestJSON, parsed.ExpectedLease)
	if err != nil {
		if errors.Is(err, ErrMutationLeaseConflict) {
			writeError(w, http.StatusConflict, "mutation_lease_conflict")
			return
		}
		a.fail(w, err)
		return
	}
	if err := a.fenceSource(a.config, parsed.TargetCellIDs); err != nil {
		a.fail(w, err)
		return
	}
	if err := a.lease.Release(lease); err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		OK          bool   `json:"ok"`
		OperationID string `json:"operationId"`
		FenceCommit string `json:"fenceCommit"`
	}{true, parsed.OperationID, a.config.ImageCommit})
}

func (a *App) fail(w http.ResponseWriter, err error) {
	fmt.Fprintln(os.Stderr, err)
	writeError(w, http.StatusInternalServerError, "broker_operation_failed")
}

func readBody(r *http.Request) []byte {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil
	}
	return body
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	encoded, err := marshalJSON(value)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{code})
}

func parseObject(body []byte) (map[string]json.RawMessage, bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, false
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil || object == nil {
		return nil, false
	}
	return object, true
}

func hasOnlyKeys(object map[string]json.RawMessage, allowed ...string) bool {
	permitted := make(map[string]struct{}, len(allowed))
	for _, key := range allowed {
		permitted[key] = struct{}{}
	}
	for key := range object {
		if _, ok := permitted[key]; !ok {
			return false
		}
	}
	return true
}

func requiredKey(object map[string]json.RawMessage, key string) (json.RawMessage, bool) {
	value, ok := object[key]
	if !ok || string(bytes.TrimSpace(value)) == "null" {
		return nil, false
	}
	return value, true
}

func optionalKey(object map[string]json.RawMessage, key string) (json.RawMessage, bool, bool) {
	value, ok := object[key]
	if !ok {
		return nil, false, true
	}
	if string(bytes.TrimSpace(value)) == "null" {
		return nil, false, false
	}
	return value, true, true
}

func parseString(raw json.RawMessage) (string, bool) {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false
	}
	if len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '"' {
		return "", false
	}
	return value, true
}

func parseInteger(raw json.RawMessage, minimum, maximum int64) (int64, bool) {
	text := string(bytes.TrimSpace(raw))
	if text == "" || text[0] == '"' || text[0] == 't' || text[0] == 'f' || text[0] == 'n' {
		return 0, false
	}
	value, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value != math.Trunc(value) ||
		value < float64(minimum) || value > float64(maximum) {
		return 0, false
	}
	return int64(value), true
}

func parseLiteralOne(raw json.RawMessage) bool {
	value, ok := parseInteger(raw, 1, 1)
	return ok && value == 1
}

func utf16Length(value string) int {
	return len(utf16.Encode([]rune(value)))
}

func stringInRange(value string, minimum, maximum int) bool {
	length := utf16Length(value)
	return length >= minimum && length <= maximum
}

func parseExpectedLease(raw json.RawMessage) (*ExpectedLease, bool) {
	object, ok := parseObject(raw)
	if !ok || !hasOnlyKeys(object, "generation", "operationId", "requestDigest") {
		return nil, false
	}
	generationRaw, ok := requiredKey(object, "generation")
	if !ok {
		return nil, false
	}
	generation, ok := parseString(generationRaw)
	if !ok || !objectGenPattern.MatchString(generation) {
		return nil, false
	}
	operationRaw, ok := requiredKey(object, "operationId")
	if !ok {
		return nil, false
	}
	operationID, ok := parseString(operationRaw)
	if !ok || !operationIDPattern.MatchString(operationID) {
		return nil, false
	}
	digestRaw, ok := requiredKey(object, "requestDigest")
	if !ok {
		return nil, false
	}
	digest, ok := parseString(digestRaw)
	if !ok || !hexDigestPattern.MatchString(digest) {
		return nil, false
	}
	return &ExpectedLease{Generation: generation, OperationID: operationID, RequestDigest: digest}, true
}

func parseCompletedFenceRecovery(raw json.RawMessage) (*CompletedFenceRecovery, bool) {
	object, ok := parseObject(raw)
	if !ok || !hasOnlyKeys(object, "attemptId", "fenceCommit", "gceOperation", "terraformStateSerial",
		"planObjectGeneration", "terraformStateObjectGeneration", "terraformStateObjectSha256") {
		return nil, false
	}
	recovery := &CompletedFenceRecovery{}
	attemptRaw, ok := requiredKey(object, "attemptId")
	if !ok {
		return nil, false
	}
	if recovery.AttemptID, ok = parseString(attemptRaw); !ok || !uuidPattern.MatchString(recovery.AttemptID) {
		return nil, false
	}
	commitRaw, ok := requiredKey(object, "fenceCommit")
	if !ok {
		return nil, false
	}
	if recovery.FenceCommit, ok = parseString(commitRaw); !ok || !commitPattern.MatchString(recovery.FenceCommit) {
		return nil, false
	}
	operationRaw, ok := requiredKey(object, "gceOperation")
	if !ok {
		return nil, false
	}
	if recovery.GCEOperation, ok = parseString(operationRaw); !ok || !stringInRange(recovery.GCEOperation, 1, 256) {
		return nil, false
	}
	serialRaw, ok := requiredKey(object, "terraformStateSerial")
	if !ok {
		return nil, false
	}
	if recovery.TerraformStateSerial, ok = parseInteger(serialRaw, 0, maxSafeInteger); !ok {
		return nil, false
	}
	planRaw, ok := requiredKey(object, "planObjectGeneration")
	if !ok {
		return nil, false
	}
	if recovery.PlanObjectGeneration, ok = parseString(planRaw); !ok || !objectGenPattern.MatchString(recovery.PlanObjectGeneration) {
		return nil, false
	}
	stateGenRaw, ok := requiredKey(object, "terraformStateObjectGeneration")
	if !ok {
		return nil, false
	}
	if recovery.TerraformStateObjectGeneration, ok = parseString(stateGenRaw); !ok || !objectGenPattern.MatchString(recovery.TerraformStateObjectGeneration) {
		return nil, false
	}
	shaRaw, ok := requiredKey(object, "terraformStateObjectSha256")
	if !ok {
		return nil, false
	}
	if recovery.TerraformStateObjectSha256, ok = parseString(shaRaw); !ok || !hexDigestPattern.MatchString(recovery.TerraformStateObjectSha256) {
		return nil, false
	}
	return recovery, true
}

func parseSupersessionRequest(body []byte) (*SupersessionRequest, bool) {
	object, ok := parseObject(body)
	if !ok || !hasOnlyKeys(object, "v", "operationId", "fenceCommit", "completedFenceRecovery", "expectedLease", "confirmation") {
		return nil, false
	}
	vRaw, ok := requiredKey(object, "v")
	if !ok || !parseLiteralOne(vRaw) {
		return nil, false
	}
	operationRaw, ok := requiredKey(object, "operationId")
	if !ok {
		return nil, false
	}
	operationID, ok := parseString(operationRaw)
	if !ok || !operationIDPattern.MatchString(operationID) {
		return nil, false
	}
	commitRaw, ok := requiredKey(object, "fenceCommit")
	if !ok {
		return nil, false
	}
	fenceCommit, ok := parseString(commitRaw)
	if !ok || !commitPattern.MatchString(fenceCommit) {
		return nil, false
	}
	var recovery *CompletedFenceRecovery
	if recoveryRaw, present, valid := optionalKey(object, "completedFenceRecovery"); !valid {
		return nil, false
	} else if present {
		recovery, ok = parseCompletedFenceRecovery(recoveryRaw)
		if !ok {
			return nil, false
		}
	}
	var expected *ExpectedLease
	if expectedRaw, present, valid := optionalKey(object, "expectedLease"); !valid {
		return nil, false
	} else if present {
		expected, ok = parseExpectedLease(expectedRaw)
		if !ok {
			return nil, false
		}
	}
	confirmationRaw, ok := requiredKey(object, "confirmation")
	if !ok {
		return nil, false
	}
	confirmation, ok := parseString(confirmationRaw)
	if !ok || confirmation != "SUPERSEDE_TARGET" {
		return nil, false
	}
	if (recovery != nil && expected == nil) || (expected != nil && expected.OperationID != operationID) {
		return nil, false
	}
	return &SupersessionRequest{
		V:                      1,
		OperationID:            operationID,
		FenceCommit:            fenceCommit,
		CompletedFenceRecovery: recovery,
		ExpectedLease:          expected,
		Confirmation:           confirmation,
	}, true
}

func parseSourceFenceRequest(body []byte) (*SourceFenceRequest, bool) {
	object, ok := parseObject(body)
	if !ok || !hasOnlyKeys(object, "v", "operationId", "fenceCommit", "targetCellIds", "expectedLease", "confirmation") {
		return nil, false
	}
	vRaw, ok := requiredKey(object, "v")
	if !ok || !parseLiteralOne(vRaw) {
		return nil, false
	}
	operationRaw, ok := requiredKey(object, "operationId")
	if !ok {
		return nil, false
	}
	operationID, ok := parseString(operationRaw)
	if !ok || !operationIDPattern.MatchString(operationID) {
		return nil, false
	}
	commitRaw, ok := requiredKey(object, "fenceCommit")
	if !ok {
		return nil, false
	}
	fenceCommit, ok := parseString(commitRaw)
	if !ok || !commitPattern.MatchString(fenceCommit) {
		return nil, false
	}
	cellsRaw, ok := requiredKey(object, "targetCellIds")
	if !ok {
		return nil, false
	}
	var cells []json.RawMessage
	if err := json.Unmarshal(cellsRaw, &cells); err != nil || cells == nil || len(cells) < 1 || len(cells) > 16 {
		return nil, false
	}
	targetCellIDs := make([]string, 0, len(cells))
	seen := make(map[string]struct{}, len(cells))
	for _, cellRaw := range cells {
		cell, ok := parseString(cellRaw)
		if !ok || !cellIDPattern.MatchString(cell) {
			return nil, false
		}
		if _, duplicate := seen[cell]; duplicate {
			return nil, false
		}
		seen[cell] = struct{}{}
		targetCellIDs = append(targetCellIDs, cell)
	}
	var expected *ExpectedLease
	if expectedRaw, present, valid := optionalKey(object, "expectedLease"); !valid {
		return nil, false
	} else if present {
		expected, ok = parseExpectedLease(expectedRaw)
		if !ok {
			return nil, false
		}
	}
	confirmationRaw, ok := requiredKey(object, "confirmation")
	if !ok {
		return nil, false
	}
	confirmation, ok := parseString(confirmationRaw)
	if !ok || confirmation != "FENCE_SOURCE" {
		return nil, false
	}
	if expected != nil && expected.OperationID != operationID {
		return nil, false
	}
	return &SourceFenceRequest{
		V:             1,
		OperationID:   operationID,
		FenceCommit:   fenceCommit,
		TargetCellIDs: targetCellIDs,
		ExpectedLease: expected,
		Confirmation:  confirmation,
	}, true
}
