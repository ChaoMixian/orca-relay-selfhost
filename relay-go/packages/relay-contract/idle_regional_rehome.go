package relaycontract

// Port of cloud/packages/relay-contract/src/idle-regional-rehome.ts.

import (
	"errors"
	"regexp"
)

// uuidPattern mirrors zod 4.6.7's uuid regex: RFC 9562 versions 1-8 with the
// RFC 4122 variant, plus the nil and max UUIDs.
var uuidPattern = regexp.MustCompile(
	`^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$`,
)

func validateUUID(value string) error {
	if !uuidPattern.MatchString(value) {
		return errors.New("invalid UUID")
	}
	return nil
}

// IdleRegionalRehomeRequest is the source cell's rehome request.
type IdleRegionalRehomeRequest struct {
	V                     int64
	AttemptID             string
	UserID                string
	RelayHostID           string
	SourceCellID          string
	SourceCellIncarnation string
	SourceAssignmentEpoch int64
	SourceGeneration      int64
	TargetCellID          string
}

// ParseIdleRegionalRehomeRequest parses IdleRegionalRehomeRequestSchema.
func ParseIdleRegionalRehomeRequest(raw []byte) (IdleRegionalRehomeRequest, error) {
	var out IdleRegionalRehomeRequest
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown(
		"v", "attemptId", "userId", "relayHostId", "sourceCellId", "sourceCellIncarnation",
		"sourceAssignmentEpoch", "sourceGeneration", "targetCellId",
	); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.AttemptID, err = obj.requiredString("attemptId", validateUUID); err != nil {
		return out, err
	}
	if out.UserID, err = obj.requiredString("userId", validateStringLength(1, 256)); err != nil {
		return out, err
	}
	if out.RelayHostID, err = obj.requiredString("relayHostId", validateRelayHostID); err != nil {
		return out, err
	}
	if out.SourceCellID, err = obj.requiredString("sourceCellId", validateStringLength(1, 128)); err != nil {
		return out, err
	}
	if out.SourceCellIncarnation, err = obj.requiredString("sourceCellIncarnation", validateUUID); err != nil {
		return out, err
	}
	if out.SourceAssignmentEpoch, err = obj.requiredInt("sourceAssignmentEpoch", validatePositiveGeneration); err != nil {
		return out, err
	}
	if out.SourceGeneration, err = obj.requiredInt("sourceGeneration", validatePositiveGeneration); err != nil {
		return out, err
	}
	if out.TargetCellID, err = obj.requiredString("targetCellId", validateStringLength(1, 128)); err != nil {
		return out, err
	}
	return out, nil
}

func validatePositiveGeneration(value int64) error {
	if err := validateGeneration(value); err != nil {
		return err
	}
	if value <= 0 {
		return errors.New("must be positive")
	}
	return nil
}

// IdleRegionalRehomeOutcome is the response outcome enum.
type IdleRegionalRehomeOutcome string

const (
	IdleRegionalRehomeOutcomeBusy      IdleRegionalRehomeOutcome = "busy"
	IdleRegionalRehomeOutcomeCommitted IdleRegionalRehomeOutcome = "committed"
	IdleRegionalRehomeOutcomeDeferred  IdleRegionalRehomeOutcome = "deferred"
	IdleRegionalRehomeOutcomeStale     IdleRegionalRehomeOutcome = "stale"
)

func validIdleRegionalRehomeOutcome(value string) bool {
	switch IdleRegionalRehomeOutcome(value) {
	case IdleRegionalRehomeOutcomeBusy, IdleRegionalRehomeOutcomeCommitted,
		IdleRegionalRehomeOutcomeDeferred, IdleRegionalRehomeOutcomeStale:
		return true
	}
	return false
}

// IdleRegionalRehomeDeferReason is a deferral reason.
type IdleRegionalRehomeDeferReason string

const (
	IdleRegionalRehomeDeferControlClosed       IdleRegionalRehomeDeferReason = "control-closed"
	IdleRegionalRehomeDeferBudgetClosed        IdleRegionalRehomeDeferReason = "budget-closed"
	IdleRegionalRehomeDeferConcurrencyLimit    IdleRegionalRehomeDeferReason = "concurrency-limit"
	IdleRegionalRehomeDeferCohortClosed        IdleRegionalRehomeDeferReason = "cohort-closed"
	IdleRegionalRehomeDeferFleetSafety         IdleRegionalRehomeDeferReason = "fleet-safety"
	IdleRegionalRehomeDeferCandidateIneligible IdleRegionalRehomeDeferReason = "candidate-ineligible"
	IdleRegionalRehomeDeferHostUnsupported     IdleRegionalRehomeDeferReason = "host-unsupported"
	IdleRegionalRehomeDeferDirectorSafetyStale IdleRegionalRehomeDeferReason = "director-safety-stale"
)

// GLOBAL_IDLE_REGIONAL_REHOME_DEFER_REASONS mirrors the global deferral list.
// Global deferrals repeat the same durable row verdict for every candidate, so
// the poll's POST walk stops.
var GLOBAL_IDLE_REGIONAL_REHOME_DEFER_REASONS = []IdleRegionalRehomeDeferReason{
	IdleRegionalRehomeDeferControlClosed,
	IdleRegionalRehomeDeferBudgetClosed,
	IdleRegionalRehomeDeferConcurrencyLimit,
	IdleRegionalRehomeDeferCohortClosed,
	IdleRegionalRehomeDeferFleetSafety,
}

// IDLE_REGIONAL_REHOME_DEFER_REASONS mirrors the complete reason list.
var IDLE_REGIONAL_REHOME_DEFER_REASONS = []IdleRegionalRehomeDeferReason{
	IdleRegionalRehomeDeferControlClosed,
	IdleRegionalRehomeDeferBudgetClosed,
	IdleRegionalRehomeDeferConcurrencyLimit,
	IdleRegionalRehomeDeferCohortClosed,
	IdleRegionalRehomeDeferFleetSafety,
	IdleRegionalRehomeDeferCandidateIneligible,
	IdleRegionalRehomeDeferHostUnsupported,
	IdleRegionalRehomeDeferDirectorSafetyStale,
}

func validIdleRegionalRehomeDeferReason(value string) bool {
	for _, reason := range IDLE_REGIONAL_REHOME_DEFER_REASONS {
		if string(reason) == value {
			return true
		}
	}
	return false
}

// IdleRegionalRehomeResponse is the cell's response. Unknown fields are
// stripped (z.object(...).strip()), and an unknown reason decodes absent so
// mixed versions retain the full walk.
type IdleRegionalRehomeResponse struct {
	V       int64
	Outcome IdleRegionalRehomeOutcome
	Reason  *IdleRegionalRehomeDeferReason
}

// ParseIdleRegionalRehomeResponse parses IdleRegionalRehomeResponseSchema.
func ParseIdleRegionalRehomeResponse(raw []byte) (IdleRegionalRehomeResponse, error) {
	var out IdleRegionalRehomeResponse
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	outcome, err := obj.requiredString("outcome", func(value string) error {
		if !validIdleRegionalRehomeOutcome(value) {
			return errors.New("invalid outcome")
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	out.Outcome = IdleRegionalRehomeOutcome(outcome)
	if reasonRaw, ok := obj.optionalRaw("reason"); ok {
		reason, err := parseStringValue(reasonRaw, nil)
		if err == nil && validIdleRegionalRehomeDeferReason(reason) {
			typed := IdleRegionalRehomeDeferReason(reason)
			out.Reason = &typed
		}
	}
	return out, nil
}

// IdleRegionalRehomeResult is what the source cell answers: busy and stale
// come from the host session, the rest from the durable commit, and reason is
// set only for a deferral.
type IdleRegionalRehomeResult struct {
	Outcome IdleRegionalRehomeOutcome
	Reason  *IdleRegionalRehomeDeferReason
}

// IdleRegionalRehomeCommit is the durable commit shape (never busy).
type IdleRegionalRehomeCommit struct {
	Outcome IdleRegionalRehomeOutcome
	Reason  *IdleRegionalRehomeDeferReason
}

// GlobalIdleRegionalRehomeDeferReason is the subset of reasons that stops the
// poll's POST walk.
type GlobalIdleRegionalRehomeDeferReason = IdleRegionalRehomeDeferReason

// IsGlobalIdleRegionalRehomeDeferral reports whether reason is global.
func IsGlobalIdleRegionalRehomeDeferral(reason *IdleRegionalRehomeDeferReason) bool {
	if reason == nil {
		return false
	}
	for _, global := range GLOBAL_IDLE_REGIONAL_REHOME_DEFER_REASONS {
		if global == *reason {
			return true
		}
	}
	return false
}
