package relayapp

// Admin and cell route handlers from app.ts.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/authn"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/controlflags"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// requireDirector writes director_only's 404 unless this process is exactly a
// director (combined workers do not serve director-only admin routes).
func (a *App) requireDirector(writer http.ResponseWriter) bool {
	if a.cfg.Role != "director" {
		writeJSON(writer, http.StatusNotFound, map[string]any{"error": "director_only"})
		return false
	}
	return true
}

// bearerFor reads and verifies one admin token. It writes invalid_token itself.
func (a *App) bearerFor(writer http.ResponseWriter, request *http.Request, verify func(token string) bool) (string, bool) {
	bearer, ok := authn.ReadBearer(request.Header.Get("Authorization"))
	if !ok || !verify(bearer) {
		writeJSON(writer, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
		return "", false
	}
	return bearer, true
}

func (a *App) bearerForRoute(writer http.ResponseWriter, request *http.Request, route string) (string, bool) {
	bearer, ok := authn.ReadBearer(request.Header.Get("Authorization"))
	if !ok || !a.verifyAdminToken(bearer, route) {
		writeJSON(writer, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
		return "", false
	}
	return bearer, true
}

func requestTooLarge(contentLength int64) bool {
	return contentLength > relaycontract.RELAY_PROTOCOL_LIMITS.MaxHTTPBodyBytes
}

func (a *App) rejectAdminOperation(writer http.ResponseWriter, err error, status int) {
	var inReserve *assignment.RelayCellInReserveModeError
	unknownReserveSet := errors.As(err, &inReserve) && inReserve.CellID == nil
	if !database.IsRelayDatabaseTransientError(err) && !unknownReserveSet {
		writeJSON(writer, status, map[string]any{"error": operationError(err)})
		return
	}
	writer.Header().Set("Retry-After", fmt.Sprint(a.cfg.PublicAssignmentRetryAfterSeconds))
	writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "database_temporarily_unavailable"})
}

func (a *App) adminDrain(writer http.ResponseWriter, request *http.Request, body []byte) {
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if err := object.rejectUnknown("v", "graceMs", "paceWindowMs"); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	graceMs, err := object.requiredInt("graceMs", 0, 60*60*1000)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	paceWindowMs, _, err := object.optionalInt("paceWindowMs", 0, drainPaceWindowMaxMs)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if a.ops.Drain != nil {
		a.ops.Drain(graceMs, paceWindowMs)
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "paceWindowMs": paceWindowMs})
}

// idleRegionalRehomeCommand is the extended request schema.
type idleRegionalRehomeCommand struct {
	Request       relaycontract.IdleRegionalRehomeRequest
	CohortPercent int64
	Safety        assignment.RegionalRehomeSafetySnapshot
}

func parseIdleRegionalRehomeCommand(raw []byte) (idleRegionalRehomeCommand, error) {
	var out idleRegionalRehomeCommand
	object, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := object.rejectUnknown(
		"v", "attemptId", "userId", "relayHostId", "sourceCellId", "sourceCellIncarnation",
		"sourceAssignmentEpoch", "sourceGeneration", "targetCellId", "cohortPercent", "directorSafety",
	); err != nil {
		return out, err
	}
	cohortRaw, err := object.requiredRaw("cohortPercent")
	if err != nil {
		return out, err
	}
	if out.CohortPercent, err = parseIntRange(cohortRaw, 0, 100); err != nil {
		return out, err
	}
	safetyRaw, err := object.requiredRaw("directorSafety")
	if err != nil {
		return out, err
	}
	if out.Safety, err = parseRegionalRehomeSafety(safetyRaw); err != nil {
		return out, err
	}
	base := make(map[string]json.RawMessage, 9)
	for _, key := range []string{"v", "attemptId", "userId", "relayHostId", "sourceCellId",
		"sourceCellIncarnation", "sourceAssignmentEpoch", "sourceGeneration", "targetCellId"} {
		if rawValue, ok := object[key]; ok {
			base[key] = rawValue
		}
	}
	encoded, err := json.Marshal(base)
	if err != nil {
		return out, err
	}
	if out.Request, err = relaycontract.ParseIdleRegionalRehomeRequest(encoded); err != nil {
		return out, err
	}
	return out, nil
}

func parseRegionalRehomeSafety(raw json.RawMessage) (assignment.RegionalRehomeSafetySnapshot, error) {
	var out assignment.RegionalRehomeSafetySnapshot
	object, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := object.rejectUnknown("observedAt", "sqlFailures", "reconnects",
		"controlActivityRecoveryFailures", "databasePoolWaiting", "databasePoolWaitersMax",
		"databasePoolWaitMsMax", "databasePoolTotal", "databasePoolIdle",
		"databasePoolOldestWaitMs"); err != nil {
		return out, err
	}
	required := []struct {
		key     string
		target  *int64
		maximum int64
	}{
		{"observedAt", &out.ObservedAt, maxJSONSafeInteger},
		{"sqlFailures", &out.SQLFailures, maxJSONSafeInteger},
		{"reconnects", &out.Reconnects, maxJSONSafeInteger},
		{"controlActivityRecoveryFailures", &out.ControlActivityRecoveryFailures, maxJSONSafeInteger},
		{"databasePoolWaiting", &out.DatabasePoolWaiting, 100},
		{"databasePoolWaitersMax", &out.DatabasePoolWaitersMax, maxJSONSafeInteger},
		{"databasePoolWaitMsMax", &out.DatabasePoolWaitMsMax, maxJSONSafeInteger},
	}
	for _, field := range required {
		value, err := object.requiredInt(field.key, 0, field.maximum)
		if err != nil {
			return out, err
		}
		*field.target = value
	}
	for _, key := range []string{"databasePoolTotal", "databasePoolIdle", "databasePoolOldestWaitMs"} {
		if _, _, err := object.optionalInt(key, 0, maxJSONSafeInteger); err != nil {
			return out, err
		}
	}
	return out, nil
}

func (a *App) adminHostIdleRehome(writer http.ResponseWriter, request *http.Request, body []byte) {
	if a.cfg.Role != "cell" || a.ops.IdleRehome == nil {
		writeJSON(writer, http.StatusNotFound, map[string]any{"error": "cell_only"})
		return
	}
	if _, ok := a.bearerFor(writer, request, a.verifyRegionalRehomeToken); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	command, err := parseIdleRegionalRehomeCommand(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if command.Request.SourceCellID != a.cfg.CellID || a.ops.CellIncarnation == "" ||
		command.Request.SourceCellIncarnation != a.ops.CellIncarnation {
		writeJSON(writer, http.StatusConflict, map[string]any{"error": "regional_rehome_source_generation_mismatch"})
		return
	}
	result, err := a.ops.IdleRehome(command.Request, command.CohortPercent, observability.RegionalRehomeSafetySnapshot{
		RegionalRehomeRuntimeSafety: observability.RegionalRehomeRuntimeSafety{
			ObservedAt:                      command.Safety.ObservedAt,
			SQLFailures:                     int(command.Safety.SQLFailures),
			Reconnects:                      int(command.Safety.Reconnects),
			ControlActivityRecoveryFailures: int(command.Safety.ControlActivityRecoveryFailures),
		},
		DatabasePoolWaiting:    int(command.Safety.DatabasePoolWaiting),
		DatabasePoolWaitersMax: int(command.Safety.DatabasePoolWaitersMax),
		DatabasePoolWaitMsMax:  command.Safety.DatabasePoolWaitMsMax,
	})
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	response := map[string]any{"v": 1, "outcome": result.Outcome}
	if result.Reason != nil {
		response["reason"] = *result.Reason
	}
	writeJSON(writer, http.StatusOK, response)
}

// regionalHostDrain is RegionalHostDrainSchema.
type regionalHostDrain struct {
	AttemptID             string
	UserID                string
	RelayHostID           string
	SourceCellID          string
	SourceCellIncarnation string
	SourceAssignmentEpoch int64
	GraceMs               int64
}

func parseRegionalHostDrain(raw []byte) (regionalHostDrain, error) {
	var out regionalHostDrain
	object, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := object.rejectUnknown("v", "attemptId", "userId", "relayHostId", "sourceCellId",
		"sourceCellIncarnation", "sourceAssignmentEpoch", "graceMs"); err != nil {
		return out, err
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		return out, errors.New("invalid v")
	}
	rawAttempt, err := object.requiredRaw("attemptId")
	if err != nil {
		return out, err
	}
	if out.AttemptID, err = parseUUID(rawAttempt); err != nil {
		return out, err
	}
	rawUser, err := object.requiredRaw("userId")
	if err != nil {
		return out, err
	}
	if out.UserID, err = parseStringLength(rawUser, 1, 256); err != nil {
		return out, err
	}
	rawHost, err := object.requiredRaw("relayHostId")
	if err != nil {
		return out, err
	}
	if out.RelayHostID, err = parseRelayHostID(rawHost); err != nil {
		return out, err
	}
	rawCell, err := object.requiredRaw("sourceCellId")
	if err != nil {
		return out, err
	}
	if out.SourceCellID, err = parseStringLength(rawCell, 1, 128); err != nil {
		return out, err
	}
	rawIncarnation, err := object.requiredRaw("sourceCellIncarnation")
	if err != nil {
		return out, err
	}
	if out.SourceCellIncarnation, err = parseUUID(rawIncarnation); err != nil {
		return out, err
	}
	if out.SourceAssignmentEpoch, err = object.requiredInt("sourceAssignmentEpoch", 1, maxJSONSafeInteger); err != nil {
		return out, err
	}
	if out.GraceMs, err = object.requiredInt("graceMs", 0, 60*60*1000); err != nil {
		return out, err
	}
	return out, nil
}

func (a *App) adminHostDrain(writer http.ResponseWriter, request *http.Request, body []byte) {
	if a.cfg.Role != "cell" || a.ops.DrainHost == nil {
		writeJSON(writer, http.StatusNotFound, map[string]any{"error": "cell_only"})
		return
	}
	if _, ok := a.bearerFor(writer, request, a.verifyRegionalRehomeToken); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	parsed, err := parseRegionalHostDrain(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if parsed.SourceCellID != a.cfg.CellID || a.ops.CellIncarnation == "" ||
		parsed.SourceCellIncarnation != a.ops.CellIncarnation {
		writeJSON(writer, http.StatusConflict, map[string]any{"error": "regional_rehome_source_generation_mismatch"})
		return
	}
	trustProbe := assignment.IsRegionalRehomeTrustProbe(
		parsed.AttemptID, parsed.UserID, parsed.RelayHostID, parsed.SourceAssignmentEpoch, parsed.GraceMs)
	var sharedRuntimeIdentityRejected bool
	if trustProbe {
		runtimeToken, err := a.regionalRehomeIdentityToken(request.Context(), a.cfg.RehomeAudience)
		if err != nil {
			a.rejectAdminOperation(writer, err, http.StatusConflict)
			return
		}
		if a.cfg.RehomeAudience == "" ||
			!a.verifyRegionalRehomeRuntimeToken(runtimeToken) || a.verifyRegionalRehomeToken(runtimeToken) {
			a.rejectAdminOperation(writer, errors.New("regional_rehome_shared_runtime_rejection_not_proven"), http.StatusConflict)
			return
		}
		if a.ops.RegionalRehomeTrustProbeHostExists == nil ||
			a.ops.RegionalRehomeTrustProbeHostExists(assignment.AssignmentIdentity{UserID: parsed.UserID, RelayHostID: parsed.RelayHostID}) {
			a.rejectAdminOperation(writer, errors.New("regional_rehome_trust_probe_host_not_absent"), http.StatusConflict)
			return
		}
		sharedRuntimeIdentityRejected = true
	}
	outcome, err := a.ops.DrainHost(connectionsDrainInput(parsed))
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	response := map[string]any{"v": 1, "outcome": outcome}
	if sharedRuntimeIdentityRejected {
		response["sharedRuntimeIdentityRejected"] = true
	}
	writeJSON(writer, http.StatusOK, response)
}

func (a *App) adminRuntimeStatus(writer http.ResponseWriter, request *http.Request, body []byte) {
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if err := object.rejectUnknown("v"); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	region := a.cfg.Region
	if region == "" {
		region = relaycontract.RELAY_DEFAULT_REGION
	}
	var imageDigest any
	if a.cfg.ImageDigest != "" {
		imageDigest = a.cfg.ImageDigest
	}
	draining := false
	if a.ops.IsDraining != nil {
		draining = a.ops.IsDraining()
	}
	protocol := int64(0)
	if a.cfg.RehomeAudience != "" && a.cfg.RehomeDirectorServiceAccount != "" {
		protocol = 3
	}
	response := map[string]any{
		"v": 1, "role": a.cfg.Role, "cellId": a.cfg.CellID,
		"cellUrl": a.cfg.CellURL, "region": region, "imageDigest": imageDigest,
		"draining": draining, "regionalRehomeProtocol": protocol,
	}
	if a.ops.CellFlags != nil && a.ops.CellFlagsConfigured {
		response["flagsApplied"] = a.ops.CellFlags()
		response["supportedFlags"] = supportedCellFlags()
		response["databasePoolMax"] = a.cfg.DatabasePoolMax
	}
	if a.ops.CellAdmitModeEffective != nil {
		response["admitModeEffective"] = a.ops.CellAdmitModeEffective()
	}
	if a.ops.CellPhonePathEffective != nil {
		response["phonePathEffective"] = a.ops.CellPhonePathEffective()
	}
	if a.cfg.Role == "director" {
		mode := "off"
		if a.ops.ReservePlacement != nil {
			mode = string(a.ops.ReservePlacement.PlacementMode())
		}
		response["reservePlacement"] = mode
	}
	if a.cfg.ConnectionHardCap == nil {
		response["connectionCapacity"] = nil
	} else {
		unobserved := 0
		if a.cfg.ConnectionUnobservedBound != nil {
			unobserved = *a.cfg.ConnectionUnobservedBound
		}
		response["connectionCapacity"] = map[string]any{
			"hardCap":                 int64(*a.cfg.ConnectionHardCap),
			"controlRebindReserve":    relaycontract.RELAY_ADMISSION_BUDGETS.ReservedHostControls,
			"ordinaryConnectionLimit": relaycontract.RelayCellAdmissionBounds(*a.cfg.ConnectionHardCap).SocketAdmissionCeiling,
			"unobservedBound":         unobserved,
			"normalAdmissionPause":    relaycontract.CellPlacementCeiling(*a.cfg.ConnectionHardCap, int64(unobserved)),
		}
	}
	var runtime any
	if a.ops.RuntimeCounts != nil {
		runtime = runtimeCountsJSON(a.ops.RuntimeCounts())
	}
	response["runtime"] = runtime
	writeJSON(writer, http.StatusOK, response)
}

func supportedCellFlags() map[string]controlflags.SupportedCellFlag {
	return controlflags.SupportedCellFlags()
}

func (a *App) adminCellHeartbeat(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, a.verifyRuntimeToken); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	heartbeat, err := parseCellHeartbeat(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if err := a.ops.Assignments.RecordCellHeartbeat(request.Context(), heartbeat); err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) adminCellRehomeStatus(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, a.verifyRuntimeToken); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	status, err := parseCellRegionalRehomeStatus(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if err := a.ops.Assignments.RecordCellRegionalRehomeStatus(request.Context(), status); err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) adminRegionalRehomePreview(writer http.ResponseWriter, request *http.Request) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerForRoute(writer, request, request.URL.Path); !ok {
		return
	}
	var safety *assignment.RegionalRehomeSafetySnapshot
	if a.ops.RegionalRehomeSafetySnapshot != nil {
		snapshot := a.ops.RegionalRehomeSafetySnapshot()
		safety = &assignment.RegionalRehomeSafetySnapshot{
			ObservedAt: snapshot.ObservedAt, SQLFailures: int64(snapshot.SQLFailures),
			Reconnects:                      int64(snapshot.Reconnects),
			ControlActivityRecoveryFailures: int64(snapshot.ControlActivityRecoveryFailures),
			DatabasePoolWaiting:             int64(snapshot.DatabasePoolWaiting),
			DatabasePoolWaitersMax:          int64(snapshot.DatabasePoolWaitersMax),
			DatabasePoolWaitMsMax:           snapshot.DatabasePoolWaitMsMax,
		}
	}
	preview, err := a.ops.Assignments.PreviewRegionalRehomeEligibility(request.Context(), safety)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	outcomes, err := a.ops.Assignments.RegionCorrectionOutcomes(request.Context())
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{
		"v": 1, "preview": encodeRegionCorrectionPreview(preview), "outcomes": encodeRegionCorrectionOutcomes(outcomes),
	})
}

func parseRegionalRehomeControl(raw []byte) (inspect bool, apply *assignment.ApplyRegionalRehomeControlInput, err error) {
	object, decodeErr := decodeJSONObject(raw)
	if decodeErr != nil {
		return false, nil, decodeErr
	}
	action, err := object.requiredString("action", func(value string) error {
		if value != "inspect" && value != "apply" {
			return errors.New("invalid action")
		}
		return nil
	})
	if err != nil {
		return false, nil, err
	}
	if action == "inspect" {
		if err := object.rejectUnknown("v", "action"); err != nil {
			return false, nil, err
		}
		if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
			return false, nil, errors.New("invalid v")
		}
		return true, nil, nil
	}
	if err := object.rejectUnknown("v", "action", "expectedGeneration", "enabled", "notBefore",
		"ratePerMinute", "preferenceMaxAgeMs", "hostCooldownMs", "drainGraceMs", "confirmation"); err != nil {
		return false, nil, err
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		return false, nil, errors.New("invalid v")
	}
	input := &assignment.ApplyRegionalRehomeControlInput{}
	if input.ExpectedGeneration, err = object.requiredInt("expectedGeneration", 0, maxJSONSafeInteger); err != nil {
		return false, nil, err
	}
	if input.Enabled, err = object.requiredBool("enabled"); err != nil {
		return false, nil, err
	}
	if input.NotBefore, err = object.requiredInt("notBefore", 0, maxJSONSafeInteger); err != nil {
		return false, nil, err
	}
	if input.RatePerMinute, err = object.requiredInt("ratePerMinute", 1, 120); err != nil {
		return false, nil, err
	}
	if input.PreferenceMaxAgeMs, err = object.requiredInt("preferenceMaxAgeMs", 60_000, 30*24*60*60_000); err != nil {
		return false, nil, err
	}
	if input.HostCooldownMs, err = object.requiredInt("hostCooldownMs", 60_000, 30*24*60*60_000); err != nil {
		return false, nil, err
	}
	if input.DrainGraceMs, err = object.requiredInt("drainGraceMs", 60_000, 60*60_000); err != nil {
		return false, nil, err
	}
	confirmation, err := object.requiredString("confirmation", func(string) error { return nil })
	if err != nil {
		return false, nil, err
	}
	expected := "DISABLE_REGIONAL_REHOMING"
	if input.Enabled {
		expected = "ENABLE_REGIONAL_REHOMING"
	}
	if confirmation != expected {
		return false, nil, errors.New("confirmation does not match state")
	}
	return false, input, nil
}

func (a *App) adminRegionalRehomeControl(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	bearer, ok := a.bearerForRoute(writer, request, request.URL.Path)
	if !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	inspect, apply, err := parseRegionalRehomeControl(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if inspect {
		control, err := a.ops.Assignments.InspectRegionalRehomeControl(request.Context())
		if err != nil {
			a.rejectAdminOperation(writer, err, http.StatusConflict)
			return
		}
		writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "control": encodeRehomeControl(control)})
		return
	}
	if !a.verifyRegionalRehomeControlApply(bearer) {
		writeJSON(writer, http.StatusForbidden, map[string]any{"error": "insufficient_permission"})
		return
	}
	control, err := a.ops.Assignments.ApplyRegionalRehomeControl(request.Context(), *apply)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "control": encodeRehomeControl(control)})
}

type trustProbeRequest struct {
	SourceCellID          string
	SourceCellIncarnation string
}

func (a *App) adminRegionalRehomeTrustProbe(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerForRoute(writer, request, request.URL.Path); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	probe, err := parseTrustProbeRequest(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if a.cfg.RehomeAudience == "" || a.cfg.RehomeDirectorServiceAccount == "" {
		writeJSON(writer, http.StatusConflict, map[string]any{"error": "regional_rehome_trust_not_configured"})
		return
	}
	status, err := a.ops.Assignments.ReserveAwareCellDeploymentStatus(request.Context(), probe.SourceCellID)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	source := status.Status
	runtimeOK := source.Runtime != nil &&
		source.Runtime.CellIncarnation == probe.SourceCellIncarnation &&
		source.Runtime.Ready && source.Runtime.HeartbeatFresh &&
		source.Runtime.RegionalRehomeProtocol >= 1
	if !runtimeOK {
		a.rejectAdminOperation(writer, errors.New("regional_rehome_trust_probe_source_unavailable"), http.StatusConflict)
		return
	}
	result, err := assignment.ProbeRegionalRehomeTrust(request.Context(), assignment.RegionalRehomeTrustProbeInput{
		SourceCellURL: source.CellURL, SourceCellID: probe.SourceCellID,
		SourceCellIncarnation: probe.SourceCellIncarnation,
		Audience:              a.cfg.RehomeAudience,
		IdentityToken: func(audience string) (string, error) {
			return a.regionalRehomeIdentityToken(request.Context(), audience)
		},
		HTTPClient: &http.Client{Transport: roundTripperFunc(a.regionalRehomeFetch)},
	})
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{
		"v": result.V,
		"dedicatedIdentity": map[string]any{
			"accepted":      result.DedicatedIdentity.Accepted,
			"firstOutcome":  result.DedicatedIdentity.FirstOutcome,
			"secondOutcome": result.DedicatedIdentity.SecondOutcome,
			"idempotent":    result.DedicatedIdentity.Idempotent,
		},
		"sharedRuntimeIdentityRejected": result.SharedRuntimeIdentityRejected,
		"proven":                        result.Proven,
	})
}

type roundTripperFunc func(ctx context.Context, request *http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request.Context(), request)
}

type adminAssignmentMove struct {
	UserID       string
	RelayHostID  string
	TargetCellID string
}

func parseAdminAssignmentMove(raw []byte) (adminAssignmentMove, error) {
	var out adminAssignmentMove
	object, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := object.rejectUnknown("v", "userId", "relayHostId", "targetCellId"); err != nil {
		return out, err
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		return out, errors.New("invalid v")
	}
	rawUser, _ := object.requiredRaw("userId")
	if out.UserID, err = parseStringLength(rawUser, 1, 256); err != nil {
		return out, err
	}
	rawHost, _ := object.requiredRaw("relayHostId")
	if out.RelayHostID, err = parseRelayHostID(rawHost); err != nil {
		return out, err
	}
	rawTarget, _ := object.requiredRaw("targetCellId")
	if out.TargetCellID, err = parseStringLength(rawTarget, 1, 128); err != nil {
		return out, err
	}
	return out, nil
}

func (a *App) adminEvacuate(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	move, err := parseAdminAssignmentMove(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	migration, err := a.ops.Assignments.StartEvacuation(request.Context(),
		assignment.AssignmentIdentity{UserID: move.UserID, RelayHostID: move.RelayHostID}, move.TargetCellID)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "migration": encodeMigration(migration)})
}

func (a *App) adminMigrationComplete(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if err := object.rejectUnknown("v", "userId", "relayHostId", "assignmentEpoch"); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	rawUser, _ := object.requiredRaw("userId")
	userID, err := parseStringLength(rawUser, 1, 256)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	rawHost, _ := object.requiredRaw("relayHostId")
	relayHostID, err := parseRelayHostID(rawHost)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	epoch, err := object.requiredInt("assignmentEpoch", 1, maxJSONSafeInteger)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if err := a.ops.Assignments.CompleteEvacuation(request.Context(),
		assignment.AssignmentIdentity{UserID: userID, RelayHostID: relayHostID}, epoch); err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) adminMigrationSupersedeCell(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	object, err := decodeJSONObject(body)
	if err != nil || object.rejectUnknown("v", "sourceCellId", "currentTargetCellId", "replacementTargetCellId", "limit", "confirmation") != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	readCell := func(key string) (string, error) {
		raw, err := object.requiredRaw(key)
		if err != nil {
			return "", err
		}
		return parseStringLength(raw, 1, 128)
	}
	source, err := readCell("sourceCellId")
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	current, err := readCell("currentTargetCellId")
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	replacement, err := readCell("replacementTargetCellId")
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	limit, err := object.requiredInt("limit", 1, 100)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	confirmation, err := object.requiredString("confirmation", func(string) error { return nil })
	if err != nil || confirmation != "SUPERSEDE_REGISTERED_CELL_MIGRATIONS" {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if source == current || source == replacement || current == replacement {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	superseded, err := a.ops.Assignments.SupersedeRegisteredCellEvacuations(request.Context(), source, current, replacement, limit)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "superseded": superseded})
}

func (a *App) adminRebalanceDormant(writer http.ResponseWriter, request *http.Request, body []byte) {
	if !a.requireDirector(writer) {
		return
	}
	if _, ok := a.bearerFor(writer, request, func(token string) bool { return a.verifyAdminToken(token, "") }); !ok {
		return
	}
	if requestTooLarge(request.ContentLength) {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	move, err := parseAdminAssignmentMove(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	value, err := a.ops.Assignments.RebalanceDormant(request.Context(),
		assignment.AssignmentIdentity{UserID: move.UserID, RelayHostID: move.RelayHostID}, move.TargetCellID)
	if err != nil {
		a.rejectAdminOperation(writer, err, http.StatusConflict)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "assignment": encodeAssignment(value)})
}
