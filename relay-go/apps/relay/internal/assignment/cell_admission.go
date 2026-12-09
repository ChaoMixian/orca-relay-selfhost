package assignment

// The cell admission selector, migration registrar, and connection-cap rules
// live in internal/cell/admission. This file keeps the assignment package's
// historical names as aliases and thin adapters; it contains no logic of its
// own.

import (
	"context"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/admission"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

// CellAdmissionState is one cell admission state.
type CellAdmissionState = admission.CellAdmissionState

const (
	CellAdmissionExistingOnly  = admission.CellAdmissionExistingOnly
	CellAdmissionMigrationOnly = admission.CellAdmissionMigrationOnly
	CellAdmissionGeneral       = admission.CellAdmissionGeneral
)

// CellAdmissionStates mirrors the valid admission states.
var CellAdmissionStates = admission.CellAdmissionStates

// CellAdmissionMembership is the selector membership shape.
type CellAdmissionMembership = admission.CellAdmissionMembership

// CellAdmissionSelector is the persisted selector.
type CellAdmissionSelector = admission.CellAdmissionSelector

// CellAdmissionIntent is the inspect intent shape.
type CellAdmissionIntent = admission.CellAdmissionIntent

// CellAdmissionSelectorInspection is the inspect result.
type CellAdmissionSelectorInspection = admission.CellAdmissionSelectorInspection

// MigrationCellRegistration is one migration cell to add.
type MigrationCellRegistration = admission.MigrationCellRegistration

// RelayCellAdmissionSelector applies and inspects selector generations.
type RelayCellAdmissionSelector = admission.RelayCellAdmissionSelector

// RelayMigrationCellRegistrar registers migration cells.
type RelayMigrationCellRegistrar = admission.RelayMigrationCellRegistrar

// CellAdmissionApplyInput is the selector apply input.
type CellAdmissionApplyInput = admission.CellAdmissionApplyInput

// CellAdmissionApplyResult is the selector apply result.
type CellAdmissionApplyResult = admission.CellAdmissionApplyResult

// AddMigrationCellsInput is the registrar input.
type AddMigrationCellsInput = admission.AddMigrationCellsInput

// AddMigrationCellsResult is the registrar result.
type AddMigrationCellsResult = admission.AddMigrationCellsResult

// RelayCellConfig mirrors the config cell entry used by startup reconciliation.
type RelayCellConfig = admission.RelayCellConfig

// CellConnectionCap is the derived connection-cap shape.
type CellConnectionCap = admission.CellConnectionCap

const (
	EffectiveHardCapSQL     = admission.EFFECTIVE_HARD_CAP_SQL
	ConnectionCapColumnsSQL = admission.CONNECTION_CAP_COLUMNS_SQL
)

// NewRelayCellAdmissionSelector constructs a selector.
func NewRelayCellAdmissionSelector(db database.RelayDatabase, now func() int64) *RelayCellAdmissionSelector {
	return admission.NewRelayCellAdmissionSelector(db, now)
}

// NewRelayMigrationCellRegistrar constructs a registrar.
func NewRelayMigrationCellRegistrar(db database.RelayDatabase, now func() int64) *RelayMigrationCellRegistrar {
	return admission.NewRelayMigrationCellRegistrar(db, now)
}

// LockedSelector reads (or initializes) the selector row under lock.
func LockedSelector(ctx context.Context, transaction database.RelayDatabase) (CellAdmissionSelector, error) {
	return admission.LockedSelector(ctx, transaction)
}

// RequireSelectorMatchesAdmission rejects a selector whose membership drifted
// from relay_cell_admission.
func RequireSelectorMatchesAdmission(ctx context.Context, db database.RelayDatabase, selector CellAdmissionSelector) error {
	return admission.RequireSelectorMatchesAdmission(ctx, db, selector)
}

// RegisterExistingOnlyCell adds a never-admitted cell (the edge placeholder) to
// the selector as existing-only. The caller holds the relay_cells lock.
func RegisterExistingOnlyCell(ctx context.Context, transaction database.RelayDatabase, cellID string, now int64) error {
	return admission.RegisterExistingOnlyCell(ctx, transaction, cellID, now)
}

func stateFromEnabled(enabled bool) CellAdmissionState {
	return admission.StateFromEnabled(enabled)
}

func isCellAdmissionState(value any) bool {
	return admission.IsCellAdmissionState(value)
}

func parseCellAdmissionState(value string) (CellAdmissionState, error) {
	return admission.ParseCellAdmissionState(value)
}

func ensureCellAdmission(ctx context.Context, transaction database.RelayDatabase, cellID string, fallback CellAdmissionState, now int64) error {
	return admission.EnsureCellAdmission(ctx, transaction, cellID, fallback, now)
}

func cellAdmissionState(ctx context.Context, db database.RelayDatabase, cellID string) (CellAdmissionState, error) {
	return admission.ReadCellAdmissionState(ctx, db, cellID)
}

func cellAdmissionStates(ctx context.Context, db database.RelayDatabase) (map[string]CellAdmissionState, error) {
	return admission.ReadCellAdmissionStates(ctx, db)
}

func setCellAdmissionBeforeBoundary(ctx context.Context, transaction database.RelayDatabase, cellID string, state CellAdmissionState, now int64) error {
	return admission.SetCellAdmissionBeforeBoundary(ctx, transaction, cellID, state, now)
}

func synchronizeCellAdmissionBoundary(ctx context.Context, transaction database.RelayDatabase, now int64) error {
	return admission.SynchronizeCellAdmissionBoundary(ctx, transaction, now)
}

func membershipSHA256(encoded string) string {
	return admission.MembershipSHA256(encoded)
}

func encodeMembership(membership CellAdmissionMembership) string {
	return admission.EncodeMembership(membership)
}

func readCellConnectionCap(row database.SqlRow) CellConnectionCap {
	return admission.ReadCellConnectionCap(row)
}

func reportedHardCapWithinLimit(limit database.SqlRow, report struct {
	ConnectionHardCap         *int64
	ConnectionUnobservedBound *int64
}) *int64 {
	return admission.ReportedHardCapWithinLimit(limit, report)
}

func lockCellConnectionLimit(ctx context.Context, transaction database.RelayDatabase, cellID string) (*database.SqlRow, error) {
	return admission.LockCellConnectionLimit(ctx, transaction, cellID)
}

func recordReportedHardCap(ctx context.Context, transaction database.RelayDatabase, limit database.SqlRow, cellID string, reportedHardCap int64) error {
	return admission.RecordReportedHardCap(ctx, transaction, limit, cellID, reportedHardCap)
}

func writeCellConnectionLimit(ctx context.Context, transaction database.RelayDatabase, cell RelayCellConfig, now int64) error {
	return admission.WriteCellConnectionLimit(ctx, transaction, cell, now)
}

// The store satisfies the startup reconciliation boundary directly: its
// RelayCellConfig is the admission package's type.
var _ admission.CellAdmissionStore = (*RelayAssignmentStore)(nil)
