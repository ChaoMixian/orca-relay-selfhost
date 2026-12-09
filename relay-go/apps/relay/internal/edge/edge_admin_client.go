// Port of cloud/apps/relay/src/edge-admin-client.ts: director -> relay edge
// admin calls. Each call is signed with its own purpose and audience and bound
// to the SHA-256 of its exact body.

package edge

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	// EDGE_ADMIN_AUDIENCE mirrors the constant.
	EDGE_ADMIN_AUDIENCE = "orca-relay-edge-admin"
	edgeAdminPurpose    = "edge-admin"
	edgeAdminTimeoutMs  = 3_000
	// EDGE_ADMIN_LOCKED_TIMEOUT_MS: calls a director makes while it holds a
	// host's assignment row lock (the push of a move), and the export of a
	// leaving host, give up sooner so a slow edge holds the lock for less.
	EDGE_ADMIN_LOCKED_TIMEOUT_MS int64 = 2_000
)

// EdgeLocationHint mirrors EdgeLocationHint.
type EdgeLocationHint string

const (
	EdgeLocationHintEnam EdgeLocationHint = "enam"
	EdgeLocationHintApac EdgeLocationHint = "apac"
)

// EdgeAssignBody mirrors EdgeAssignBody.
type EdgeAssignBody struct {
	UserID          string            `json:"userId"`
	RelayHostID     string            `json:"relayHostId"`
	CellID          string            `json:"cellId"`
	AssignmentEpoch int64             `json:"assignmentEpoch"`
	Devices         *[]EdgeDeviceRow  `json:"devices,omitempty"`
	LocationHint    *EdgeLocationHint `json:"locationHint,omitempty"`
}

// EdgeAssignOutcome is one assign answer outcome.
type EdgeAssignOutcome string

const (
	EdgeAssignApplied   EdgeAssignOutcome = "applied"
	EdgeAssignUnchanged EdgeAssignOutcome = "unchanged"
	EdgeAssignStale     EdgeAssignOutcome = "stale"
	EdgeAssignConflict  EdgeAssignOutcome = "conflict"
)

var edgeAssignOutcomes = map[EdgeAssignOutcome]struct{}{
	EdgeAssignApplied:   {},
	EdgeAssignUnchanged: {},
	EdgeAssignStale:     {},
	EdgeAssignConflict:  {},
}

// EdgeAssignResult mirrors EdgeAssignResult.
type EdgeAssignResult struct {
	Outcome         EdgeAssignOutcome
	AssignmentEpoch int64
}

// EdgeExportAssignment is the edge's assignment, when it held one.
type EdgeExportAssignment struct {
	UserID          string
	CellID          string
	AssignmentEpoch int64
}

// EdgeExportResult mirrors EdgeExportResult.
type EdgeExportResult struct {
	// Outcome is "busy" or "exported".
	Outcome    string
	Assignment *EdgeExportAssignment
	Devices    []json.RawMessage
}

// EdgeDrainResult mirrors EdgeDrainResult.
type EdgeDrainResult struct {
	// Outcome is "drained" or "idle". Controls is set only for drained.
	Outcome  string
	Controls int64
}

// EdgeAdminCallOptions mirrors EdgeAdminCallOptions.
type EdgeAdminCallOptions struct {
	TimeoutMs *int64
}

// EdgeAdmin mirrors EdgeAdmin.
type EdgeAdmin interface {
	Assign(ctx context.Context, body EdgeAssignBody, options *EdgeAdminCallOptions) (EdgeAssignResult, error)
	ExportHost(ctx context.Context, relayHostID string) (EdgeExportResult, error)
	Drain(ctx context.Context, relayHostID string) (EdgeDrainResult, error)
}

// EdgeAdminUnavailableError: the edge did not give a usable answer (network,
// timeout, 5xx, auth); the caller retries later.
type EdgeAdminUnavailableError struct {
	Reason string
}

func (e *EdgeAdminUnavailableError) Error() string {
	return "relay_edge_admin_unavailable:" + e.Reason
}

// EdgeLocationHintOf mirrors edgeLocationHint: objects never move, so the
// first push decides where a host's object lives.
func EdgeLocationHintOf(region *relaycontract.RelayRegion) EdgeLocationHint {
	if region != nil && *region == relaycontract.RelayRegionAsiaEast2 {
		return EdgeLocationHintApac
	}
	return EdgeLocationHintEnam
}

// edgeLocationHint is the unexported spelling the edge internals use.
func edgeLocationHint(region *relaycontract.RelayRegion) EdgeLocationHint {
	return EdgeLocationHintOf(region)
}

func edgeAdminUnavailable(reason string) error {
	return &EdgeAdminUnavailableError{Reason: reason}
}

// CreateEdgeAdminOptions configures CreateEdgeAdmin.
type CreateEdgeAdminOptions struct {
	CellURL    string
	SigningKey []byte
	Issuer     string
	HTTPClient *http.Client
	TimeoutMs  *int64
}

type edgeAdminClaims struct {
	Purpose    string `json:"purpose"`
	Op         string `json:"op"`
	BodySHA256 string `json:"bodySha256"`
	jwt.RegisteredClaims
}

// CreateEdgeAdmin mirrors createEdgeAdmin.
func CreateEdgeAdmin(options CreateEdgeAdminOptions) EdgeAdmin {
	client := options.HTTPClient
	if client == nil {
		client = &http.Client{}
	}
	call := func(ctx context.Context, op, body string, timeoutMs int64) (int, any, error) {
		token, err := signEdgeAdminCall(options.SigningKey, options.Issuer, op, body)
		if err != nil {
			return 0, nil, edgeAdminUnavailable("network")
		}
		requestContext, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
		defer cancel()
		request, err := http.NewRequestWithContext(requestContext, http.MethodPost, options.CellURL+"/__admin/"+op, bytes.NewReader([]byte(body)))
		if err != nil {
			return 0, nil, edgeAdminUnavailable("network")
		}
		request.Header.Set("authorization", "Bearer "+token)
		request.Header.Set("content-type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			return 0, nil, edgeAdminUnavailable("network")
		}
		defer response.Body.Close()
		// 409 carries a decision (stale, conflict, busy); anything else that is
		// not 200 is unusable.
		if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusConflict {
			_, _ = io.Copy(io.Discard, response.Body)
			return 0, nil, edgeAdminUnavailable(fmt.Sprintf("status_%d", response.StatusCode))
		}
		decoder := json.NewDecoder(response.Body)
		decoder.UseNumber()
		var decoded any
		if err := decoder.Decode(&decoded); err != nil {
			return 0, nil, edgeAdminUnavailable("body")
		}
		// response.json() rejects trailing content.
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			return 0, nil, edgeAdminUnavailable("body")
		}
		return response.StatusCode, decoded, nil
	}
	return &edgeAdmin{call: call, defaultTimeoutMs: options.TimeoutMs}
}

var _ EdgeAdmin = (*edgeAdmin)(nil)

type edgeAdmin struct {
	call             func(ctx context.Context, op, body string, timeoutMs int64) (int, any, error)
	defaultTimeoutMs *int64
}

func (a *edgeAdmin) timeout(options *EdgeAdminCallOptions) int64 {
	if options != nil && options.TimeoutMs != nil {
		return *options.TimeoutMs
	}
	if a.defaultTimeoutMs != nil {
		return *a.defaultTimeoutMs
	}
	return edgeAdminTimeoutMs
}

func (a *edgeAdmin) Assign(ctx context.Context, body EdgeAssignBody, options *EdgeAdminCallOptions) (EdgeAssignResult, error) {
	timeout := a.timeout(options)
	raw, err := json.Marshal(body)
	if err != nil {
		return EdgeAssignResult{}, edgeAdminUnavailable("network")
	}
	_, decoded, err := a.call(ctx, "assign", string(raw), timeout)
	if err != nil {
		return EdgeAssignResult{}, err
	}
	result, ok := decoded.(map[string]any)
	if !ok {
		return EdgeAssignResult{}, edgeAdminUnavailable("assign_answer")
	}
	outcome, ok := result["outcome"].(string)
	if !ok {
		return EdgeAssignResult{}, edgeAdminUnavailable("assign_answer")
	}
	if _, valid := edgeAssignOutcomes[EdgeAssignOutcome(outcome)]; !valid {
		return EdgeAssignResult{}, edgeAdminUnavailable("assign_answer")
	}
	epoch, ok := safeInteger(result["assignmentEpoch"])
	if !ok {
		return EdgeAssignResult{}, edgeAdminUnavailable("assign_answer")
	}
	return EdgeAssignResult{Outcome: EdgeAssignOutcome(outcome), AssignmentEpoch: epoch}, nil
}

func (a *edgeAdmin) ExportHost(ctx context.Context, relayHostID string) (EdgeExportResult, error) {
	timeout := a.timeout(nil)
	if timeout > EDGE_ADMIN_LOCKED_TIMEOUT_MS {
		timeout = EDGE_ADMIN_LOCKED_TIMEOUT_MS
	}
	raw, err := json.Marshal(map[string]any{"relayHostId": relayHostID})
	if err != nil {
		return EdgeExportResult{}, edgeAdminUnavailable("network")
	}
	_, decoded, err := a.call(ctx, "export", string(raw), timeout)
	if err != nil {
		return EdgeExportResult{}, err
	}
	result, ok := decoded.(map[string]any)
	if !ok {
		return EdgeExportResult{}, edgeAdminUnavailable("export_answer")
	}
	outcome, _ := result["outcome"].(string)
	if outcome == "busy" {
		return EdgeExportResult{Outcome: "busy"}, nil
	}
	devices, isArray := result["devices"].([]any)
	if outcome != "exported" || !isArray {
		return EdgeExportResult{}, edgeAdminUnavailable("export_answer")
	}
	exported := EdgeExportResult{Outcome: outcome, Devices: make([]json.RawMessage, 0, len(devices))}
	for _, device := range devices {
		encoded, err := json.Marshal(device)
		if err != nil {
			return EdgeExportResult{}, edgeAdminUnavailable("export_answer")
		}
		exported.Devices = append(exported.Devices, json.RawMessage(encoded))
	}
	if assignment, ok := result["assignment"].(map[string]any); ok {
		exported.Assignment = &EdgeExportAssignment{
			UserID: stringValue(assignment["userId"]),
			CellID: stringValue(assignment["cellId"]),
		}
		if epoch, ok := safeInteger(assignment["assignmentEpoch"]); ok {
			exported.Assignment.AssignmentEpoch = epoch
		}
	} else if assignmentPresent, present := result["assignment"]; present && truthyJSON(assignmentPresent) {
		exported.Assignment = &EdgeExportAssignment{}
	}
	return exported, nil
}

func (a *edgeAdmin) Drain(ctx context.Context, relayHostID string) (EdgeDrainResult, error) {
	timeout := a.timeout(nil)
	raw, err := json.Marshal(map[string]any{"relayHostId": relayHostID})
	if err != nil {
		return EdgeDrainResult{}, edgeAdminUnavailable("network")
	}
	status, decoded, err := a.call(ctx, "drain", string(raw), timeout)
	if err != nil {
		return EdgeDrainResult{}, err
	}
	result, ok := decoded.(map[string]any)
	if !ok {
		return EdgeDrainResult{}, edgeAdminUnavailable("drain_answer")
	}
	outcome, _ := result["outcome"].(string)
	if status == http.StatusOK && outcome == "idle" {
		return EdgeDrainResult{Outcome: "idle"}, nil
	}
	controls, validControls := safeInteger(result["controls"])
	if status != http.StatusOK || outcome != "drained" || !validControls {
		return EdgeDrainResult{}, edgeAdminUnavailable("drain_answer")
	}
	return EdgeDrainResult{Outcome: "drained", Controls: controls}, nil
}

func signEdgeAdminCall(signingKey []byte, issuer, op, body string) (string, error) {
	digest := sha256.Sum256([]byte(body))
	now := time.Now().Unix()
	claims := edgeAdminClaims{
		Purpose:    edgeAdminPurpose,
		Op:         op,
		BodySHA256: base64.RawURLEncoding.EncodeToString(digest[:]),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Audience:  jwt.ClaimStrings{EDGE_ADMIN_AUDIENCE},
			IssuedAt:  jwt.NewNumericDate(time.Unix(now, 0)),
			ExpiresAt: jwt.NewNumericDate(time.Unix(now+60, 0)),
			ID:        randomJTI(),
		},
	}
	token := &jwt.Token{
		Header: map[string]any{"alg": jwt.SigningMethodHS256.Alg()},
		Claims: claims,
		Method: jwt.SigningMethodHS256,
	}
	return token.SignedString(signingKey)
}

func randomJTI() string {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		// crypto/rand never fails on a supported platform; a zero JTI would
		// still be refused by the edge as a replay.
		return base64.RawURLEncoding.EncodeToString(buffer)
	}
	return base64.RawURLEncoding.EncodeToString(buffer)
}

func safeInteger(value any) (int64, bool) {
	switch typed := value.(type) {
	case json.Number:
		parsed, err := strconv.ParseFloat(string(typed), 64)
		if err != nil {
			return 0, false
		}
		return safeFloat(parsed)
	case float64:
		return safeFloat(typed)
	case int64:
		if typed > 1<<53-1 || typed < -(1<<53-1) {
			return 0, false
		}
		return typed, true
	case int:
		if int64(typed) > 1<<53-1 || int64(typed) < -(1<<53-1) {
			return 0, false
		}
		return int64(typed), true
	default:
		return 0, false
	}
}

func safeFloat(value float64) (int64, bool) {
	if math.IsInf(value, 0) || math.IsNaN(value) || value != math.Trunc(value) || math.Abs(value) > 1<<53-1 {
		return 0, false
	}
	return int64(value), true
}

func stringValue(value any) string {
	typed, _ := value.(string)
	return typed
}

func truthyJSON(value any) bool {
	switch typed := value.(type) {
	case nil:
		return false
	case bool:
		return typed
	case string:
		return typed != ""
	case json.Number:
		parsed, err := strconv.ParseFloat(string(typed), 64)
		return err == nil && parsed != 0
	case float64:
		return typed != 0
	default:
		return true
	}
}
