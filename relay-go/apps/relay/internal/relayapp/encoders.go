package relayapp

// JSON encoders and remaining request schemas from app.ts.

import (
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/admission"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/seats"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func runtimeCountsJSON(counts observability.RelayRuntimeCounts) map[string]any {
	encoded := map[string]any{
		"totalConnections":   counts.TotalConnections,
		"preAuthConnections": counts.PreAuthConnections,
		"controls":           counts.Controls,
		"splices":            counts.Splices,
		"pendingSplices":     counts.PendingSplices,
		"queuedBytes":        counts.QueuedBytes,
	}
	if counts.InFlightConnections != nil {
		encoded["inFlightConnections"] = *counts.InFlightConnections
	}
	if counts.ReservedConnectionUnits != nil {
		encoded["reservedConnectionUnits"] = *counts.ReservedConnectionUnits
	}
	if counts.EnforcedConnectionUnits != nil {
		encoded["enforcedConnectionUnits"] = *counts.EnforcedConnectionUnits
	}
	if counts.ResumeAuditDropped != nil {
		encoded["resumeAuditDropped"] = *counts.ResumeAuditDropped
	}
	return encoded
}

func encodeAssignment(value *assignment.RelayAssignment) any {
	if value == nil {
		return nil
	}
	return map[string]any{
		"userId": value.UserID, "relayHostId": value.RelayHostID,
		"cellId": value.CellID, "cellUrl": value.CellURL,
		"assignmentEpoch": value.AssignmentEpoch, "leaseExpiresAt": value.LeaseExpiresAt,
		"region": value.Region,
	}
}

func encodeMigration(value *assignment.RelayAssignmentMigration) any {
	if value == nil {
		return nil
	}
	encoded := map[string]any{
		"userId": value.UserID, "relayHostId": value.RelayHostID,
		"sourceCellId": value.SourceCellID, "targetCellId": value.TargetCellID,
		"previousEpoch": value.PreviousEpoch, "assignmentEpoch": value.AssignmentEpoch,
		"expiresAt": value.ExpiresAt,
	}
	if value.TargetRegisteredAt != nil {
		encoded["targetRegisteredAt"] = *value.TargetRegisteredAt
	}
	return encoded
}

func encodeOpenMigration(value *assignment.HostWhereaboutsOpenMigration) map[string]any {
	encoded := map[string]any{
		"sourceCellId": value.SourceCellID, "targetCellId": value.TargetCellID,
		"previousEpoch": value.PreviousEpoch, "assignmentEpoch": value.AssignmentEpoch,
		"expiresAt": value.ExpiresAt,
	}
	if value.TargetRegisteredAt != nil {
		encoded["targetRegisteredAt"] = *value.TargetRegisteredAt
	}
	return encoded
}

func encodeRegionCorrection(value relaycontract.RegionCorrectionResponse) map[string]any {
	encoded := map[string]any{"v": value.V}
	if value.Window != nil {
		encoded["window"] = map[string]any{
			"generation": value.Window.Generation, "expiresAt": value.Window.ExpiresAt,
			"assignmentEpoch": value.Window.AssignmentEpoch,
			"incumbentRegion": value.Window.IncumbentRegion,
			"policyVersion":   value.Window.PolicyVersion,
		}
	}
	if value.ReportStatus != nil {
		encoded["reportStatus"] = *value.ReportStatus
	}
	return encoded
}

func encodeRegionCorrectionPreview(value assignment.RegionCorrectionPreview) map[string]any {
	encoded := map[string]any{
		"observedAt": value.ObservedAt, "newClaimsEnabled": value.NewClaimsEnabled,
		"cohortPercent": value.CohortPercent, "openMigrations": value.OpenMigrations,
		"availableMigrationSlots": value.AvailableMigrationSlots,
		"counts":                  value.Counts, "abortedLast24Hours": value.AbortedLast24Hours,
	}
	if value.GlobalSafetyFailure != nil {
		encoded["globalSafetyFailure"] = *value.GlobalSafetyFailure
	} else {
		encoded["globalSafetyFailure"] = nil
	}
	return encoded
}

func encodeRegionCorrectionOutcomes(values []assignment.RegionCorrectionOutcomeRow) []any {
	encoded := make([]any, 0, len(values))
	for _, value := range values {
		entry := map[string]any{
			"sourceCellId": value.SourceCellID, "targetCellId": value.TargetCellID,
			"state": value.State, "count": value.Count, "oldestOpenMs": value.OldestOpenMs,
		}
		if value.State == "registering" || value.State == "registered" {
			entry["targetReservedUnits"] = value.TargetReservedUnits
		}
		encoded = append(encoded, entry)
	}
	return encoded
}

func encodeRehomeControl(value assignment.RegionalRehomeControl) map[string]any {
	return map[string]any{
		"generation": value.Generation, "enabled": value.Enabled,
		"observationStartedAt": value.ObservationStartedAt, "notBefore": value.NotBefore,
		"ratePerMinute": value.RatePerMinute, "preferenceMaxAgeMs": value.PreferenceMaxAgeMs,
		"hostCooldownMs": value.HostCooldownMs, "drainGraceMs": value.DrainGraceMs,
	}
}

func encodeSelector(value assignment.CellAdmissionSelector) map[string]any {
	encoded := map[string]any{
		"generation": value.Generation,
		"membership": value.Membership,
	}
	if value.AttemptID != nil {
		encoded["attemptId"] = *value.AttemptID
	} else {
		encoded["attemptId"] = nil
	}
	return encoded
}

func encodeIntent(value assignment.CellAdmissionIntent) map[string]any {
	return map[string]any{
		"attemptId": value.AttemptID, "expectedGeneration": value.ExpectedGeneration,
		"intendedGeneration": value.IntendedGeneration,
		"previousMembership": value.PreviousMembership,
		"membership":         value.Membership, "state": value.State,
	}
}

func encodeFenceAttempt(value assignment.CellFenceAttempt) map[string]any {
	encoded := map[string]any{
		"attemptId": value.AttemptID, "environment": value.Environment,
		"cellId": value.CellID, "cellIncarnation": value.CellIncarnation,
		"migName": value.MigName, "instanceGroup": value.InstanceGroup,
		"generationIdentity": value.GenerationIdentity, "fenceCommit": value.FenceCommit,
		"planSha256": value.PlanSha256, "planObjectName": value.PlanObjectName,
		"varFileSha256":                  value.VarFileSha256,
		"terraformStateLineage":          value.TerraformStateLineage,
		"terraformStateSerial":           value.TerraformStateSerial,
		"terraformStateObjectGeneration": value.TerraformStateObjectGeneration,
		"terraformStateObjectSha256":     value.TerraformStateObjectSha256,
		"requestReason":                  value.RequestReason,
		"createdAt":                      value.CreatedAt, "expiresAt": value.ExpiresAt,
	}
	if value.PlanObjectGeneration != nil {
		encoded["planObjectGeneration"] = *value.PlanObjectGeneration
	}
	if value.GceOperation != nil {
		encoded["gceOperation"] = *value.GceOperation
	}
	if value.ApplyStartedAt != nil {
		encoded["applyStartedAt"] = *value.ApplyStartedAt
	}
	if value.CompletedAt != nil {
		encoded["completedAt"] = *value.CompletedAt
	}
	if value.AbortedAt != nil {
		encoded["abortedAt"] = *value.AbortedAt
	}
	invocations := make([]any, 0, len(value.ApplyInvocations))
	for _, invocation := range value.ApplyInvocations {
		invocations = append(invocations, encodeFenceInvocation(invocation))
	}
	encoded["applyInvocations"] = invocations
	return encoded
}

func encodeFenceInvocation(value assignment.CellFenceApplyInvocation) map[string]any {
	encoded := map[string]any{
		"invocationId": value.InvocationID, "requestReason": value.RequestReason,
		"startedAt": value.StartedAt,
	}
	if value.GceOperation != nil {
		encoded["gceOperation"] = *value.GceOperation
	}
	return encoded
}

func encodeDrainAttempt(value assignment.CellDrainAttempt) map[string]any {
	encoded := map[string]any{
		"attemptId": value.AttemptID, "cellId": value.CellID,
		"cellIncarnation": value.CellIncarnation, "traceValue": value.TraceValue,
		"plannedGraceMs": value.PlannedGraceMs, "state": value.State,
		"preparedAt": value.PreparedAt,
	}
	optional := func(key string, pointer *int64) {
		if pointer != nil {
			encoded[key] = *pointer
		}
	}
	optional("sendMayHaveStartedAt", value.SendMayHaveStartedAt)
	optional("sendPermitExpiresAt", value.SendPermitExpiresAt)
	optional("applicationReceiptAt", value.ApplicationReceiptAt)
	optional("backendSuccessStatus", value.BackendSuccessStatus)
	optional("retryAfter", value.RetryAfter)
	optional("recoverForwardAttemptedAt", value.RecoverForwardAttemptedAt)
	optional("provenNotDeliveredAt", value.ProvenNotDeliveredAt)
	if value.BackendInstance != nil {
		encoded["backendInstance"] = *value.BackendInstance
	}
	if value.ReceiptCellIncarnation != nil {
		encoded["receiptCellIncarnation"] = *value.ReceiptCellIncarnation
	}
	return encoded
}

func encodeEvacuationStatus(value assignment.CellEvacuationStatus) map[string]any {
	encoded := map[string]any{
		"inProgress":               value.InProgress,
		"targetRegistered":         value.TargetRegistered,
		"registeredSourceActive":   value.RegisteredSourceActive,
		"registeredCompletable":    value.RegisteredCompletable,
		"registeredTargetInactive": value.RegisteredTargetInactive,
		"completed":                value.Completed, "blocked": value.Blocked,
		"expiredUnregistered":                   value.ExpiredUnregistered,
		"repairableExpiredUnregistered":         value.RepairableExpiredUnregistered,
		"abortableExpiredUnregistered":          value.AbortableExpiredUnregistered,
		"blockedExpiredUnregistered":            value.BlockedExpiredUnregistered,
		"blockedExpiredOnNewerTargetAssignment": value.BlockedExpiredOnNewerTargetAssignment,
	}
	if value.OldestExpiresAt != nil {
		encoded["oldestExpiresAt"] = *value.OldestExpiresAt
	} else {
		encoded["oldestExpiresAt"] = nil
	}
	if value.OldestRemainingMs != nil {
		encoded["oldestRemainingMs"] = *value.OldestRemainingMs
	} else {
		encoded["oldestRemainingMs"] = nil
	}
	return encoded
}

func encodeCellDeploymentBaseStatus(value assignment.CellDeploymentBaseStatus) map[string]any {
	encoded := map[string]any{
		"cellId": value.CellID, "cellUrl": value.CellURL, "region": value.Region,
		"enabled": value.Enabled, "admissionState": value.AdmissionState,
		"capacityRequests":   value.CapacityRequests,
		"runtime":            nil,
		"connectionCapacity": nil,
	}
	if value.Runtime != nil {
		encoded["runtime"] = map[string]any{
			"cellUrl": value.Runtime.CellURL, "cellIncarnation": value.Runtime.CellIncarnation,
			"startedAt": value.Runtime.StartedAt, "ready": value.Runtime.Ready,
			"observedRequests":       value.Runtime.ObservedRequests,
			"lastHeartbeatAt":        value.Runtime.LastHeartbeatAt,
			"heartbeatFresh":         value.Runtime.HeartbeatFresh,
			"regionalRehomeProtocol": value.Runtime.RegionalRehomeProtocol,
		}
	}
	if value.ConnectionCapacity != nil {
		capacity := value.ConnectionCapacity
		entry := map[string]any{
			"hardCap":                    capacity.HardCap,
			"effectiveHardCap":           capacity.EffectiveHardCap,
			"controlRebindReserve":       capacity.ControlRebindReserve,
			"ordinaryConnectionLimit":    capacity.OrdinaryConnectionLimit,
			"unobservedBound":            capacity.UnobservedBound,
			"normalAdmissionPause":       capacity.NormalAdmissionPause,
			"observedConnections":        capacity.ObservedConnections,
			"inFlightConnections":        capacity.InFlightConnections,
			"reservedConnectionUnits":    capacity.ReservedConnectionUnits,
			"enforcedConnectionUnits":    capacity.EnforcedConnectionUnits,
			"pendingControlReservations": capacity.PendingControlReservations,
			"heartbeatFresh":             capacity.HeartbeatFresh,
		}
		if capacity.ReportedHardCap != nil {
			entry["reportedHardCap"] = *capacity.ReportedHardCap
		}
		encoded["connectionCapacity"] = entry
	}
	return encoded
}

func encodeCellDeploymentStatus(value assignment.CellDeploymentStatus) map[string]any {
	encoded := encodeCellDeploymentBaseStatus(value.CellDeploymentBaseStatus)
	encoded["reservedRequests"] = value.ReservedRequests
	encoded["assignments"] = value.Assignments
	encoded["activityLeases"] = value.ActivityLeases
	encoded["activityRequestUnits"] = value.ActivityRequestUnits
	encoded["restartBlockingActivityLeases"] = value.RestartBlockingActivityLeases
	encoded["restartBlockingActivityRequestUnits"] = value.RestartBlockingActivityRequestUnits
	encoded["restartBlockingReservedRequests"] = value.RestartBlockingReservedRequests
	encoded["outgoingMigrations"] = value.OutgoingMigrations
	encoded["incomingMigrations"] = value.IncomingMigrations
	return encoded
}

func encodeReserveCellStatus(value assignment.ReserveCellStatus) map[string]any {
	encoded := map[string]any{
		"admitMode": value.AdmitMode, "feedStatus": value.FeedStatus,
		"polledAgeMs": value.PolledAgeMs, "incarnation": value.Incarnation,
		"draining": value.Draining, "controls": value.Controls, "seats": value.Seats,
	}
	optional := func(key string, pointer *int64) {
		if pointer != nil {
			encoded[key] = *pointer
		} else {
			encoded[key] = nil
		}
	}
	optional("bookings", value.Bookings)
	optional("units", value.Units)
	optional("ceiling", value.Ceiling)
	optional("free", value.Free)
	if value.IntakePerSec != nil {
		encoded["intakePerSec"] = *value.IntakePerSec
	} else {
		encoded["intakePerSec"] = nil
	}
	return encoded
}

// ---- heartbeat/status request schemas ----

func validURL(value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return errors.New("invalid url")
	}
	return nil
}

func parseCellHeartbeat(raw []byte) (assignment.CellHeartbeat, error) {
	var out assignment.CellHeartbeat
	object, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := object.rejectUnknown("v", "cellId", "cellUrl", "region", "cellIncarnation",
		"startedAt", "ready", "observedRequests", "totalConnections", "inFlightConnections",
		"reservedConnectionUnits", "enforcedConnectionUnits", "connectionInclusionWatermark",
		"connectionHardCap", "connectionUnobservedBound"); err != nil {
		return out, err
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		return out, errors.New("invalid v")
	}
	if out.CellID, err = object.requiredString("cellId", validCellID); err != nil {
		return out, err
	}
	rawURL, _ := object.requiredRaw("cellUrl")
	if out.CellURL, err = parseURLMax2048(rawURL); err != nil || !isCanonicalRelayOrigin(out.CellURL) {
		return out, errors.New("invalid cell url")
	}
	region := relaycontract.RELAY_DEFAULT_REGION
	if rawRegion, ok := object.optionalRaw("region"); ok {
		value, err := parseStringValue(rawRegion)
		if err != nil || !relaycontract.ValidRelayRegion(value) {
			return out, errors.New("invalid region")
		}
		region = relaycontract.RelayRegion(value)
	}
	out.Region = &region
	if out.CellIncarnation, err = object.requiredString("cellIncarnation", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.StartedAt, err = object.requiredInt("startedAt", 1, maxJSONSafeInteger); err != nil {
		return out, err
	}
	if out.Ready, err = object.requiredBool("ready"); err != nil {
		return out, err
	}
	if out.ObservedRequests, err = object.requiredInt("observedRequests", 0, 100_000); err != nil {
		return out, err
	}
	telemetry := []struct {
		key   string
		value **int64
		max   int64
	}{
		{"totalConnections", &out.TotalConnections, 100_000},
		{"inFlightConnections", &out.InFlightConnections, 100_000},
		{"reservedConnectionUnits", &out.ReservedConnectionUnits, 100_000},
		{"enforcedConnectionUnits", &out.EnforcedConnectionUnits, 100_000},
		{"connectionHardCap", &out.ConnectionHardCap, maxJSONSafeInteger},
		{"connectionUnobservedBound", &out.ConnectionUnobservedBound, relaycontract.RELAY_MAX_CELL_CONNECTION_UNOBSERVED_BOUND},
	}
	present := 0
	for _, field := range telemetry {
		rawValue, ok := object.optionalRaw(field.key)
		if !ok {
			continue
		}
		value, err := parseIntRange(rawValue, 0, field.max)
		if err != nil {
			return out, err
		}
		*field.value = &value
		present++
	}
	if rawValue, ok := object.optionalRaw("connectionInclusionWatermark"); ok {
		value, err := parseIntRange(rawValue, 0, maxJSONSafeInteger)
		if err != nil {
			return out, err
		}
		out.ConnectionInclusionWatermark = &value
	}
	// Zod's superRefine: connection telemetry is all six fields or none.
	if present > 0 && present != len(telemetry) {
		return out, errors.New("connection telemetry must be complete")
	}
	if out.ConnectionHardCap != nil {
		if !relaycontract.IsRelayCellConnectionHardCap(*out.ConnectionHardCap) {
			return out, errors.New("invalid hard cap")
		}
		if out.ConnectionUnobservedBound != nil &&
			*out.ConnectionUnobservedBound > relaycontract.RelayCellAdmissionBounds(relaycontract.RelayCellConnectionHardCap(*out.ConnectionHardCap)).MaxUnobservedBound {
			return out, errors.New("connection unobserved bound must leave ordinary admission capacity")
		}
	}
	if out.EnforcedConnectionUnits != nil && out.TotalConnections != nil &&
		out.InFlightConnections != nil && out.ReservedConnectionUnits != nil &&
		*out.EnforcedConnectionUnits != *out.TotalConnections+*out.InFlightConnections+*out.ReservedConnectionUnits {
		return out, errors.New("connection telemetry sum does not match")
	}
	return out, nil
}

func parseCellRegionalRehomeStatus(raw []byte) (assignment.CellRegionalRehomeStatus, error) {
	var out assignment.CellRegionalRehomeStatus
	object, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := object.rejectUnknown("v", "cellId", "cellIncarnation", "regionalRehomeProtocol", "safety"); err != nil {
		return out, err
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		return out, errors.New("invalid v")
	}
	if out.CellID, err = object.requiredString("cellId", validCellID); err != nil {
		return out, err
	}
	if out.CellIncarnation, err = object.requiredString("cellIncarnation", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.RegionalRehomeProtocol, err = object.requiredInt("regionalRehomeProtocol", 0, 3); err != nil {
		return out, err
	}
	safetyRaw, err := object.requiredRaw("safety")
	if err != nil {
		return out, err
	}
	if out.Safety, err = parseRegionalRehomeSafety(safetyRaw); err != nil {
		return out, err
	}
	return out, nil
}

func parseTrustProbeRequest(raw []byte) (trustProbeRequest, error) {
	var out trustProbeRequest
	object, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := object.rejectUnknown("v", "sourceCellId", "sourceCellIncarnation"); err != nil {
		return out, err
	}
	if value, err := object.requiredInt("v", 1, 1); err != nil || value != 1 {
		return out, errors.New("invalid v")
	}
	if out.SourceCellID, err = object.requiredString("sourceCellId", validCellID); err != nil {
		return out, err
	}
	if out.SourceCellIncarnation, err = object.requiredString("sourceCellIncarnation", func(value string) error {
		if !uuidPattern.MatchString(value) {
			return errors.New("invalid uuid")
		}
		return nil
	}); err != nil {
		return out, err
	}
	return out, nil
}

// ---- helpers ----

func toAdmissionMembership(value assignment.CellAdmissionMembership) admission.CellAdmissionMembership {
	return admission.CellAdmissionMembership{
		ExistingOnly: value.ExistingOnly, MigrationOnly: value.MigrationOnly, General: value.General,
	}
}

func fromAdmissionMembership(value admission.CellAdmissionMembership) assignment.CellAdmissionMembership {
	return assignment.CellAdmissionMembership{
		ExistingOnly: value.ExistingOnly, MigrationOnly: value.MigrationOnly, General: value.General,
	}
}

var _ = time.Now
var _ = seats.SeatFeedCellLive
var _ = json.Marshal
