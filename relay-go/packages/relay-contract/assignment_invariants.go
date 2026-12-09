package relaycontract

// Port of cloud/packages/relay-contract/src/assignment-invariants.ts.

import "errors"

// AssignmentLimits mirrors ASSIGNMENT_LIMITS.
type AssignmentLimits struct {
	ActivityLeaseMs  int64
	DormantTTLMs     int64
	MigrationLeaseMs int64
}

// ASSIGNMENT_LIMITS mirrors the TS constant object.
var ASSIGNMENT_LIMITS = AssignmentLimits{
	ActivityLeaseMs:  90 * 1000,
	DormantTTLMs:     24 * 60 * 60 * 1000,
	MigrationLeaseMs: 15 * 60 * 1000,
}

// AssignmentActivity is a durable assignment activity record.
type AssignmentActivity struct {
	RelayHostID          string
	CellID               string
	AssignmentEpoch      int64
	LeaseExpiresAt       int64
	LastActivityAt       int64
	ReservedControls     int64
	ReservedSplices      int64
	ReservedInvites      int64
	PendingInstalls      int64
	PendingConfirmations int64
	MigrationLeases      int64
}

// ParseAssignmentActivity parses AssignmentActivitySchema (strict object).
func ParseAssignmentActivity(raw []byte) (AssignmentActivity, error) {
	var out AssignmentActivity
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown(
		"relayHostId", "cellId", "assignmentEpoch", "leaseExpiresAt", "lastActivityAt",
		"reservedControls", "reservedSplices", "reservedInvites", "pendingInstalls",
		"pendingConfirmations", "migrationLeases",
	); err != nil {
		return out, err
	}
	if out.RelayHostID, err = obj.requiredString("relayHostId", validateRelayHostID); err != nil {
		return out, err
	}
	if out.CellID, err = obj.requiredString("cellId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.AssignmentEpoch, err = obj.requiredInt("assignmentEpoch", validateGeneration); err != nil {
		return out, err
	}
	if out.LeaseExpiresAt, err = obj.requiredInt("leaseExpiresAt", validateEpochMs); err != nil {
		return out, err
	}
	if out.LastActivityAt, err = obj.requiredInt("lastActivityAt", validateEpochMs); err != nil {
		return out, err
	}
	if out.ReservedControls, err = obj.requiredInt("reservedControls", validateNonNegativeInt); err != nil {
		return out, err
	}
	if out.ReservedSplices, err = obj.requiredInt("reservedSplices", validateNonNegativeInt); err != nil {
		return out, err
	}
	if out.ReservedInvites, err = obj.requiredInt("reservedInvites", validateNonNegativeInt); err != nil {
		return out, err
	}
	if out.PendingInstalls, err = obj.requiredInt("pendingInstalls", validateNonNegativeInt); err != nil {
		return out, err
	}
	if out.PendingConfirmations, err = obj.requiredInt("pendingConfirmations", validateNonNegativeInt); err != nil {
		return out, err
	}
	if out.MigrationLeases, err = obj.requiredInt("migrationLeases", validateNonNegativeInt); err != nil {
		return out, err
	}
	return out, nil
}

// HasAssignmentActivity mirrors hasAssignmentActivity.
func HasAssignmentActivity(record AssignmentActivity) bool {
	return record.ReservedControls+
		record.ReservedSplices+
		record.ReservedInvites+
		record.PendingInstalls+
		record.PendingConfirmations+
		record.MigrationLeases > 0
}

// MayNormallyReassign mirrors mayNormallyReassign.
func MayNormallyReassign(record AssignmentActivity, now int64) bool {
	return !HasAssignmentActivity(record) && now >= record.LastActivityAt+ASSIGNMENT_LIMITS.DormantTTLMs
}

// EvacuationCommit is a committed evacuation move.
type EvacuationCommit struct {
	RelayHostID            string
	SourceCellID           string
	TargetCellID           string
	PreviousEpoch          int64
	AssignmentEpoch        int64
	TargetCapacityReserved bool
}

// ParseEvacuationCommit parses EvacuationCommitSchema, including its
// refinements (target differs, epoch increments exactly once).
func ParseEvacuationCommit(raw []byte) (EvacuationCommit, error) {
	var out EvacuationCommit
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown(
		"relayHostId", "sourceCellId", "targetCellId", "previousEpoch",
		"assignmentEpoch", "targetCapacityReserved",
	); err != nil {
		return out, err
	}
	if out.RelayHostID, err = obj.requiredString("relayHostId", validateRelayHostID); err != nil {
		return out, err
	}
	if out.SourceCellID, err = obj.requiredString("sourceCellId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.TargetCellID, err = obj.requiredString("targetCellId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.PreviousEpoch, err = obj.requiredInt("previousEpoch", validateGeneration); err != nil {
		return out, err
	}
	if out.AssignmentEpoch, err = obj.requiredInt("assignmentEpoch", validateGeneration); err != nil {
		return out, err
	}
	if out.TargetCapacityReserved, err = obj.requiredBool("targetCapacityReserved"); err != nil {
		return out, err
	}
	if !out.TargetCapacityReserved {
		return out, errors.New("targetCapacityReserved: expected true")
	}
	if out.SourceCellID == out.TargetCellID {
		return out, errors.New("target cell must differ")
	}
	if out.AssignmentEpoch != out.PreviousEpoch+1 {
		return out, errors.New("epoch must increment exactly once")
	}
	return out, nil
}

func validateNonNegativeInt(value int64) error {
	if value < 0 {
		return errors.New("must be nonnegative")
	}
	return nil
}

func validatePositiveInt(value int64) error {
	if value <= 0 {
		return errors.New("must be positive")
	}
	return nil
}
