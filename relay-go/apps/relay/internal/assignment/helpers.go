package assignment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// Local constants mirror the TypeScript sources.
const (
	EdgeCellID = "edge"

	reserveModeCacheMS                     = 5_000
	reserveModeStaleMS                     = 60_000
	reserveModeFailureBackoffMS            = 5_000
	cellAdmitEffectiveFreshMS              = 45_000
	reserveModeFailureLogMS                = 60_000
	assignmentLockRetryDeadlineMS          = 15_000
	stickyAssignmentRowWaitMS              = 1_000
	cellInventoryLockTimeoutMS             = 500
	strandedMinGrantAgeMS                  = 60_000
	strandedRecentActivityMS               = 15 * 60_000
	rollIsolatedAdmission                  = CellAdmissionMigrationOnly
	rollIsolationStampMaxAgeMS             = 2 * 60 * 60_000
	regionPreferenceRetentionMS            = 30 * 24 * 60 * 60_000
	regionalRehomeUnregisteredRefreshMS    = 5 * 60_000
	regionalRehomeMaxRefreshMS             = 24 * 60 * 60_000
	regionalRehomeRedrainIntervalMS        = 60_000
	regionalRehomeRedrainSendLimit         = 20
	regionalRehomeQuarantineFailures       = 3
	regionalRehomeQuarantineMS             = 15 * 60_000
	regionalRehomeQuarantineExclusionLimit = 50
	regionalRehomeQuarantineMemoryLimit    = 1_000
	regionalRehomeFailureBudget            = 3
	regionalRehomeObservationMS            = 24 * 60 * 60_000
	assignmentLockRetryMaxDelayMS          = 50
	lateArrivalDebtRetentionMS             = 10 * 60_000
	releasedControlReservationRetentionMS  = 24 * 60 * 60_000
	cellFenceTTLMS                         = 5 * 60_000
	cellFenceAttemptTTLMS                  = 60 * 60_000
	cellDrainSendPermitMS                  = 30_000
	maxDrainAccountingRepairAttempts       = 3
	maxSafeInteger                         = int64(1<<53 - 1)
)

type activityColumnMap map[AssignmentActivityKind]string

var activityColumn = activityColumnMap{
	ActivityControl:      "reserved_controls",
	ActivitySplice:       "reserved_splices",
	ActivityInvite:       "reserved_invites",
	ActivityInstall:      "pending_installs",
	ActivityConfirmation: "pending_confirmations",
	ActivityMigration:    "migration_leases",
}

var activityRequestUnits = map[AssignmentActivityKind]int64{
	ActivityControl:      1,
	ActivitySplice:       2,
	ActivityInvite:       1,
	ActivityInstall:      1,
	ActivityConfirmation: 1,
	ActivityMigration:    1,
}

func validActivityKind(value string) (AssignmentActivityKind, bool) {
	kind := AssignmentActivityKind(value)
	_, ok := activityRequestUnits[kind]
	return kind, ok
}

var cellReservationUpdate = `UPDATE relay_cells SET reserved_requests =
     CASE WHEN reserved_requests + ? < 0 THEN 0 ELSE reserved_requests + ? END,
     updated_at = ?
   WHERE cell_id = ?
     AND (? <= 0 OR reserved_requests + ? <= capacity_requests)
   RETURNING cell_id`

const cellFenceAttemptSelect = `
  SELECT attempts.*, bindings.plan_object_name, bindings.plan_object_generation,
         bindings.var_file_sha256, bindings.terraform_state_lineage,
         bindings.terraform_state_serial, bindings.terraform_state_object_generation,
         bindings.terraform_state_object_sha256, bindings.request_reason
  FROM relay_cell_fence_attempts attempts
  JOIN relay_cell_fence_plan_bindings bindings
    ON bindings.attempt_id = attempts.attempt_id`

var abortableExpiredMigration = `(
  (
    migration.target_registered_at IS NULL
    AND NOT EXISTS (
      SELECT 1 FROM relay_post_drain_migration_pins pin
      WHERE pin.user_id = migration.user_id
        AND pin.relay_host_id = migration.relay_host_id
        AND pin.assignment_epoch = migration.assignment_epoch
    )
  )
  OR ` + abandonedRegisteredMigration + `
)`

// excludeCellsSQL appends `AND column NOT IN (...)` for non-empty cell IDs.
func excludeCellsSQL(column string, cellIDs []string) string {
	if len(cellIDs) == 0 {
		return ""
	}
	placeholders := make([]string, len(cellIDs))
	for index := range placeholders {
		placeholders[index] = "?"
	}
	return " AND " + column + " NOT IN (" + strings.Join(placeholders, ", ") + ")"
}

func sqlText(row database.SqlRow, field string) string {
	value, present := row[field]
	if !present {
		panic("invalid_" + field)
	}
	switch typed := value.(type) {
	case string:
		return typed
	case []byte:
		return string(typed)
	default:
		panic("invalid_" + field)
	}
}

func optionalSQLText(row database.SqlRow, field string) *string {
	value, present := row[field]
	if !present || value == nil {
		return nil
	}
	text := sqlText(row, field)
	return &text
}

func sqlInt(row database.SqlRow, field string) int64 {
	value, present := row[field]
	if !present {
		panic("invalid_" + field)
	}
	if value == nil {
		// TypeScript's Number(null) is 0 for a nullable database column.
		return 0
	}
	result, ok := integerValue(value)
	if !ok {
		panic("invalid_" + field)
	}
	return result
}

func optionalSQLInt(row database.SqlRow, field string) *int64 {
	value, present := row[field]
	if !present || value == nil {
		return nil
	}
	result, ok := integerValue(value)
	if !ok {
		panic("invalid_" + field)
	}
	return &result
}

// numericInteger converts Postgres' SUM(numeric) result.
func numericInteger(value pgtype.Numeric) (int64, bool) {
	if !value.Valid {
		return 0, false
	}
	if asInt, err := value.Int64Value(); err == nil && asInt.Valid {
		return asInt.Int64, true
	}
	if asFloat, err := value.Float64Value(); err == nil && asFloat.Valid {
		return integerValue(asFloat.Float64)
	}
	return 0, false
}

func integerValue(value any) (int64, bool) {
	switch typed := value.(type) {
	case int64:
		return typed, typed >= -maxSafeInteger && typed <= maxSafeInteger
	case int:
		return int64(typed), int64(typed) >= -maxSafeInteger && int64(typed) <= maxSafeInteger
	case int32:
		return int64(typed), true
	case uint32:
		return int64(typed), true
	case uint64:
		if typed > uint64(maxSafeInteger) {
			return 0, false
		}
		return int64(typed), true
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) || typed != math.Trunc(typed) ||
			typed < -float64(maxSafeInteger) || typed > float64(maxSafeInteger) {
			return 0, false
		}
		return int64(typed), true
	case float32:
		value64 := float64(typed)
		return integerValue(value64)
	case string:
		parsed, err := strconv.ParseInt(typed, 10, 64)
		if err != nil {
			return 0, false
		}
		return parsed, parsed >= -maxSafeInteger && parsed <= maxSafeInteger
	case []byte:
		return integerValue(string(typed))
	case pgtype.Numeric:
		return numericInteger(typed)
	case *pgtype.Numeric:
		if typed == nil {
			return 0, false
		}
		return numericInteger(*typed)
	case pgtype.Int8:
		if typed.Valid {
			return typed.Int64, true
		}
		return 0, false
	case pgtype.Int4:
		if typed.Valid {
			return int64(typed.Int32), true
		}
		return 0, false
	case pgtype.Float8:
		if typed.Valid {
			return integerValue(typed.Float64)
		}
		return 0, false
	default:
		return 0, false
	}
}

func derefInt(value *int64, fallback int64) int64 {
	if value == nil {
		return fallback
	}
	return *value
}

func optionalRelayRegion(row database.SqlRow, field string) (*relaycontract.RelayRegion, error) {
	value := optionalSQLText(row, field)
	if value == nil {
		return nil, nil
	}
	return parseRelayRegion(*value, field)
}

func relayRegion(row database.SqlRow, field string) (relaycontract.RelayRegion, error) {
	region, err := parseRelayRegion(sqlText(row, field), field)
	if err != nil {
		return "", err
	}
	return *region, nil
}

func parseRelayRegion(value, field string) (*relaycontract.RelayRegion, error) {
	for _, region := range relaycontract.RELAY_REGIONS {
		if string(region) == value {
			typed := region
			return &typed, nil
		}
	}
	return nil, fmt.Errorf("invalid region field %s", field)
}

func cellRow(row database.SqlRow, region relaycontract.RelayRegion) CellRow {
	return CellRow{CellID: sqlText(row, "cell_id"), CellURL: sqlText(row, "cell_url"), Region: region}
}

type CellRow struct {
	CellID  string
	CellURL string
	Region  relaycontract.RelayRegion
}

func activityLeaseByID(rows []database.SqlRow, activityID string) *database.SqlRow {
	for index := range rows {
		if sqlText(rows[index], "activity_id") == activityID {
			return &rows[index]
		}
	}
	return nil
}

func activityKindOf(row database.SqlRow) (AssignmentActivityKind, error) {
	kind, ok := validActivityKind(sqlText(row, "activity_kind"))
	if !ok {
		return "", errors.New("invalid_activity_kind")
	}
	return kind, nil
}

func holdsControlLease(rows []database.SqlRow, cellID string, assignmentEpoch int64) bool {
	pendingID := pendingControlActivityID(assignmentEpoch)
	for _, row := range rows {
		if kind, err := activityKindOf(row); err != nil || kind != ActivityControl {
			continue
		}
		if sqlText(row, "cell_id") != cellID {
			continue
		}
		activityID := sqlText(row, "activity_id")
		if activityID == pendingID || !strings.HasPrefix(activityID, "control-pending:") {
			return true
		}
	}
	return false
}

type activityCountsValue struct {
	Control      int64
	Splice       int64
	Invite       int64
	Install      int64
	Confirmation int64
	Migration    int64
}

func emptyActivityCounts() activityCountsValue { return activityCountsValue{} }

func activityCountsOf(rows []database.SqlRow) activityCountsValue {
	counts := emptyActivityCounts()
	for _, row := range rows {
		kind, err := activityKindOf(row)
		if err != nil {
			panic(err)
		}
		switch kind {
		case ActivityControl:
			counts.Control++
		case ActivitySplice:
			counts.Splice++
		case ActivityInvite:
			counts.Invite++
		case ActivityInstall:
			counts.Install++
		case ActivityConfirmation:
			counts.Confirmation++
		case ActivityMigration:
			counts.Migration++
		}
	}
	return counts
}

func leaseRequestUnits(rows []database.SqlRow) int64 {
	var total int64
	for _, row := range rows {
		total += sqlInt(row, "request_units")
	}
	return total
}

func leaseUnitsByCell(rows []database.SqlRow) map[string]int64 {
	units := make(map[string]int64)
	for _, row := range rows {
		cellID := sqlText(row, "cell_id")
		units[cellID] += sqlInt(row, "request_units")
	}
	return units
}

func activityUnitsForCell(rows []database.SqlRow, cellID string) int64 {
	var total int64
	for _, row := range rows {
		if sqlText(row, "cell_id") == cellID {
			total += sqlInt(row, "request_units")
		}
	}
	return total
}

func requestUnits(row database.SqlRow) int64 {
	return sqlInt(row, "reserved_controls") +
		2*sqlInt(row, "reserved_splices") +
		sqlInt(row, "reserved_invites") +
		sqlInt(row, "pending_installs") +
		sqlInt(row, "pending_confirmations") +
		sqlInt(row, "migration_leases")
}

func activityRecord(row database.SqlRow) relaycontract.AssignmentActivity {
	return relaycontract.AssignmentActivity{
		RelayHostID:          sqlText(row, "relay_host_id"),
		CellID:               sqlText(row, "cell_id"),
		AssignmentEpoch:      sqlInt(row, "assignment_epoch"),
		LeaseExpiresAt:       sqlInt(row, "lease_expires_at"),
		LastActivityAt:       sqlInt(row, "last_activity_at"),
		ReservedControls:     sqlInt(row, "reserved_controls"),
		ReservedSplices:      sqlInt(row, "reserved_splices"),
		ReservedInvites:      sqlInt(row, "reserved_invites"),
		PendingInstalls:      sqlInt(row, "pending_installs"),
		PendingConfirmations: sqlInt(row, "pending_confirmations"),
		MigrationLeases:      sqlInt(row, "migration_leases"),
	}
}

func pendingControlActivityID(assignmentEpoch int64) string {
	return fmt.Sprintf("control-pending:%d", assignmentEpoch)
}

func migrationActivityID(assignmentEpoch int64) string {
	return fmt.Sprintf("migration:%d", assignmentEpoch)
}

func validateActivityID(activityID string) error {
	if activityID == "" || len(activityID) > 256 {
		return errors.New("invalid_activity_id")
	}
	return nil
}

func assignmentKey(userID, relayHostID string) string {
	return userID + "\x00" + relayHostID
}

func hostKeyIdentity(identity AssignmentIdentity) string {
	return assignmentKey(identity.UserID, identity.RelayHostID)
}

func isDatabaseLockUnavailable(err error) bool {
	return err != nil && err.Error() == "database_lock_unavailable"
}

func isDatabaseLockTimeout(err error) bool {
	if err == nil {
		return false
	}
	var codeError interface{ SQLState() string }
	if errors.As(err, &codeError) {
		return codeError.SQLState() == "55P03"
	}
	var codeCarrier interface{ Code() string }
	if errors.As(err, &codeCarrier) {
		return codeCarrier.Code() == "55P03"
	}
	return strings.Contains(err.Error(), "55P03")
}

func cellInventoryLockOptions(mode CellInventoryLockMode) database.RelayLockOptions {
	switch mode {
	case CellInventoryLockNoWait:
		return database.RelayLockOptions{FailIfUnavailable: true, MeasureHoldMs: true}
	case CellInventoryLockPoolDefault:
		return database.RelayLockOptions{MeasureHoldMs: true}
	default:
		return database.RelayLockOptions{LockTimeoutMs: new(int64(cellInventoryLockTimeoutMS)), MeasureHoldMs: true}
	}
}

func waitForAssignmentLockRetry(deadline int64) {
	remainingMs := deadline - nowMillis()
	if remainingMs < 0 {
		remainingMs = 0
	}
	maxDelayMs := int64(assignmentLockRetryMaxDelayMS)
	if remainingMs < maxDelayMs {
		maxDelayMs = remainingMs
	}
	delayMs := int64(0)
	if maxDelayMs > 0 {
		delayMs = rand.Int64N(maxDelayMs + 1)
	}
	time.Sleep(time.Duration(delayMs) * time.Millisecond)
}

func nowMillis() int64 { return time.Now().UnixMilli() }

var processStart = time.Now()

func performanceNow() float64 {
	return float64(time.Since(processStart)) / float64(time.Millisecond)
}

// withTransaction is a small helper for the callback-style database API.
func withTransaction(ctx context.Context, db database.RelayDatabase, operation func(context.Context, database.RelayDatabase) error, options *database.RelayTransactionOptions) error {
	return db.Transaction(ctx, operation, options)
}

func isIncompleteMigration(err error) bool {
	if err == nil {
		return false
	}
	switch err.Error() {
	case "migration_target_not_registered",
		"migration_source_still_active",
		"migration_target_not_active",
		"migration_assignment_mismatch",
		"migration_source_admission_changed",
		"migration_target_admission_changed",
		"migration_source_runtime_not_quiescent",
		"migration_source_runtime_not_dead",
		"migration_target_runtime_not_ready",
		"migration_cell_inventory_busy",
		"migration_activity_accounting_mismatch",
		"migration_activity_topology_mismatch",
		"migration_activity_lease_shape_mismatch",
		"migration_cell_reservation_accounting_mismatch",
		"cell_fence_attestation_missing":
		return true
	}
	return false
}

func isMissingMigration(err error) bool {
	return err != nil && err.Error() == "migration_not_found"
}

func warnSweepCellInventoryBusy(sweep string, skipped int64) {
	if skipped == 0 {
		return
	}
	warnJSON(map[string]any{"event": "orca_relay_sweep_cell_inventory_busy", "sweep": sweep, "skipped": skipped})
}

func warnJSON(fields map[string]any) {
	// The TypeScript emits JSON objects on stdout/stderr. Go's encoding keeps
	// field order non-deterministic but the content is what matters.
	line, err := marshalJSON(fields)
	if err != nil {
		return
	}
	warnLine(string(line))
}

func warnLine(line string) {
	fmt.Fprintln(os.Stderr, line)
}

func marshalJSON(fields map[string]any) ([]byte, error) {
	return json.Marshal(fields)
}
