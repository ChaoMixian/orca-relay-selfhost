package admission

// Exported entry points mirroring the TypeScript module surface. The ported
// selector keeps its internal helpers unexported; these wrappers are what the
// edge and director call.

import (
	"context"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

// StateFromEnabled maps an enabled flag to the admission state.
func StateFromEnabled(enabled bool) CellAdmissionState { return stateFromEnabled(enabled) }

// EnabledForState maps an admission state to the enabled column.
func EnabledForState(state CellAdmissionState) int64 { return enabledForState(state) }

// IsCellAdmissionState narrows a value without throwing.
func IsCellAdmissionState(value any) bool { return isCellAdmissionState(value) }

// ParseCellAdmissionState parses a persisted admission state.
func ParseCellAdmissionState(value string) (CellAdmissionState, error) {
	return parseCellAdmissionState(value)
}

// EnsureCellAdmission inserts the fallback admission state when absent.
func EnsureCellAdmission(ctx context.Context, transaction database.RelayDatabase, cellID string, fallback CellAdmissionState, now int64) error {
	return ensureCellAdmission(ctx, transaction, cellID, fallback, now)
}

// ReadCellAdmissionState reads one cell's admission state.
func ReadCellAdmissionState(ctx context.Context, db database.RelayDatabase, cellID string) (CellAdmissionState, error) {
	return cellAdmissionState(ctx, db, cellID)
}

// ReadCellAdmissionStates reads every cell's admission state.
func ReadCellAdmissionStates(ctx context.Context, db database.RelayDatabase) (map[string]CellAdmissionState, error) {
	return cellAdmissionStates(ctx, db)
}

// SetCellAdmissionBeforeBoundary changes admission before a selector boundary.
func SetCellAdmissionBeforeBoundary(ctx context.Context, transaction database.RelayDatabase, cellID string, state CellAdmissionState, now int64) error {
	return setCellAdmissionBeforeBoundary(ctx, transaction, cellID, state, now)
}

// SynchronizeCellAdmissionBoundary rewrites the generation-zero selector.
func SynchronizeCellAdmissionBoundary(ctx context.Context, transaction database.RelayDatabase, now int64) error {
	return synchronizeCellAdmissionBoundary(ctx, transaction, now)
}

// EncodeMembership encodes a normalized membership exactly as persisted.
func EncodeMembership(membership CellAdmissionMembership) string {
	return encodeMembership(membership)
}

// DecodeMembership decodes a persisted membership and normalizes it.
func DecodeMembership(value string) (CellAdmissionMembership, error) {
	return decodeMembership(value)
}

// NormalizeMembershipChecked sorts membership lists and reports duplicates.
func NormalizeMembershipChecked(membership CellAdmissionMembership) (CellAdmissionMembership, error) {
	return normalizeMembershipChecked(membership)
}

// MembershipSHA256 is the selector fingerprint over encoded membership.
func MembershipSHA256(encoded string) string {
	return membershipSHA256(encoded)
}
