package assignment

// Port of cloud/apps/relay/src/assignment/migrations/.

import (
	"context"
	"fmt"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

// RegisteredMigrationAbandonMS is the ordinary recovery wait.
const RegisteredMigrationAbandonMS int64 = 24 * 60 * 60 * 1_000

// DurallyFencedMigrationSource is the durable-fence source predicate.
const DurablyFencedMigrationSource = `(
  EXISTS (
    SELECT 1 FROM relay_cell_committed_fences committed_source_fence
    JOIN relay_cell_fence_attempts source_fence_attempt
      ON source_fence_attempt.attempt_id = committed_source_fence.attempt_id
    JOIN relay_cell_runtime source_runtime
      ON source_runtime.cell_id = committed_source_fence.cell_id
    WHERE committed_source_fence.cell_id = migration.source_cell_id
      AND source_fence_attempt.cell_id = committed_source_fence.cell_id
      AND source_fence_attempt.cell_incarnation = committed_source_fence.cell_incarnation
      AND source_fence_attempt.completed_at IS NOT NULL
      AND source_fence_attempt.aborted_at IS NULL
      AND source_runtime.cell_incarnation = committed_source_fence.cell_incarnation
      AND committed_source_fence.attested_at >= source_runtime.last_heartbeat_at
  )
  OR EXISTS (
    SELECT 1 FROM relay_cell_legacy_fence_adoptions adopted_source_fence
    JOIN relay_cell_runtime source_runtime
      ON source_runtime.cell_id = adopted_source_fence.cell_id
    WHERE adopted_source_fence.cell_id = migration.source_cell_id
      AND source_runtime.cell_incarnation = adopted_source_fence.cell_incarnation
      AND adopted_source_fence.attested_at >= source_runtime.last_heartbeat_at
  )
)`
const durablyFencedMigrationSource = DurablyFencedMigrationSource

// AbandonedRegisteredMigration is the abandoned-registered predicate.
const AbandonedRegisteredMigration = `(
  migration.target_registered_at IS NOT NULL
  AND
  migration.expires_at <= ?
  AND
  (
    EXISTS (
      SELECT 1 FROM relay_cells target_cell
      JOIN relay_cell_admission target_admission
        ON target_admission.cell_id = target_cell.cell_id
      WHERE target_cell.cell_id = migration.target_cell_id
        AND target_cell.enabled = 0
        AND target_admission.admission_state = 'existing-only'
        AND target_admission.updated_at <= ?
    )
    OR (
      EXISTS (
        SELECT 1 FROM relay_cells source_cell
        JOIN relay_cell_admission source_admission
          ON source_admission.cell_id = source_cell.cell_id
        WHERE source_cell.cell_id = migration.source_cell_id
          AND source_cell.enabled = 0
          AND source_admission.admission_state = 'existing-only'
          AND (
            source_admission.updated_at <= ?
            OR ` + DurablyFencedMigrationSource + `
          )
      )
      AND EXISTS (
        SELECT 1 FROM relay_cells target_cell
        JOIN relay_cell_admission target_admission
          ON target_admission.cell_id = target_cell.cell_id
        WHERE target_cell.cell_id = migration.target_cell_id
          AND target_cell.enabled = 1
          AND target_admission.admission_state IN ('migration-only', 'general')
      )
      AND NOT EXISTS (
        SELECT 1 FROM relay_assignment_activity_leases source_activity
        WHERE source_activity.user_id = migration.user_id
          AND source_activity.relay_host_id = migration.relay_host_id
          AND source_activity.cell_id = migration.source_cell_id
      )
    )
  )
  AND NOT EXISTS (
    SELECT 1 FROM relay_assignment_activity_leases target_control
    WHERE target_control.user_id = migration.user_id
      AND target_control.relay_host_id = migration.relay_host_id
      AND target_control.cell_id = migration.target_cell_id
      AND target_control.activity_kind = 'control'
      AND target_control.activity_id NOT LIKE 'control-pending:%'
  )
)`
const abandonedRegisteredMigration = AbandonedRegisteredMigration

// DrainMigrationRowLookup indexes one locked inventory by host.
type DrainMigrationRowLookup struct {
	rows  []database.SqlRow
	index map[string]map[string][]database.SqlRow
	// nil means not built; invalid indexes the fallback scan.
	indexed bool
	invalid bool
}

// NewDrainMigrationRowLookup builds a lookup over already-read rows.
func NewDrainMigrationRowLookup(rows []database.SqlRow) *DrainMigrationRowLookup {
	return &DrainMigrationRowLookup{rows: rows}
}

func (l *DrainMigrationRowLookup) group(identity AssignmentIdentity) []database.SqlRow {
	if !l.indexed && !l.invalid {
		index, ok := indexDrainMigrationRows(l.rows)
		if !ok {
			l.invalid = true
		} else {
			l.index = index
		}
		l.indexed = true
	}
	if l.invalid {
		return nil
	}
	hosts := l.index[identity.UserID]
	if hosts == nil {
		return nil
	}
	return hosts[identity.RelayHostID]
}

// First returns the first row for identity.
func (l *DrainMigrationRowLookup) First(identity AssignmentIdentity) *database.SqlRow {
	group := l.group(identity)
	if l.invalid {
		for index := range l.rows {
			if matchesDrainIdentity(l.rows[index], identity) {
				return &l.rows[index]
			}
		}
		return nil
	}
	if len(group) == 0 {
		return nil
	}
	return &group[0]
}

// All returns every row for identity.
func (l *DrainMigrationRowLookup) All(identity AssignmentIdentity) []database.SqlRow {
	if l.invalid {
		result := make([]database.SqlRow, 0)
		for _, row := range l.rows {
			if matchesDrainIdentity(row, identity) {
				result = append(result, row)
			}
		}
		return result
	}
	group := l.group(identity)
	if group == nil {
		return []database.SqlRow{}
	}
	return group
}

func matchesDrainIdentity(row database.SqlRow, identity AssignmentIdentity) bool {
	return sqlText(row, "user_id") == identity.UserID && sqlText(row, "relay_host_id") == identity.RelayHostID
}

func indexDrainMigrationRows(rows []database.SqlRow) (map[string]map[string][]database.SqlRow, bool) {
	index := make(map[string]map[string][]database.SqlRow)
	for _, row := range rows {
		userValue, userPresent := row["user_id"]
		hostValue, hostPresent := row["relay_host_id"]
		if !userPresent || !hostPresent {
			return nil, false
		}
		userID, userOK := userValue.(string)
		hostID, hostOK := hostValue.(string)
		if !userOK || !hostOK {
			return nil, false
		}
		hosts := index[userID]
		if hosts == nil {
			hosts = make(map[string][]database.SqlRow)
			index[userID] = hosts
		}
		hosts[hostID] = append(hosts[hostID], row)
	}
	return index, true
}

// RegisteredMigrationInventory is the migration inventory shape.
type RegisteredMigrationInventory struct {
	Open      int64
	Inactive  int64
	Abandoned int64
	Pairs     []RegisteredMigrationPair
}

// RegisteredMigrationPair is one source/target pair.
type RegisteredMigrationPair struct {
	SourceCellID string
	TargetCellID string
	Open         int64
	Inactive     int64
	Abandoned    int64
}

// ReadRegisteredMigrationInventory reads the inventory.
func ReadRegisteredMigrationInventory(ctx context.Context, db database.RelayDatabase, now int64) (RegisteredMigrationInventory, error) {
	abandonedBefore := now - RegisteredMigrationAbandonMS
	openRows, err := db.Query(ctx,
		`SELECT migration.source_cell_id, migration.target_cell_id, COUNT(*) AS open
     FROM relay_assignment_migrations migration
     WHERE migration.completed_at IS NULL AND migration.aborted_at IS NULL
     GROUP BY migration.source_cell_id, migration.target_cell_id
     ORDER BY migration.source_cell_id, migration.target_cell_id`, nil)
	if err != nil {
		return RegisteredMigrationInventory{}, err
	}
	inactiveRows, err := db.Query(ctx,
		`SELECT migration.source_cell_id, migration.target_cell_id,
            COUNT(*) AS inactive,
            COALESCE(SUM(CASE WHEN `+AbandonedRegisteredMigration+`
                              THEN 1 ELSE 0 END), 0) AS abandoned
     FROM relay_assignment_migrations migration
     WHERE migration.target_registered_at IS NOT NULL
       AND migration.completed_at IS NULL AND migration.aborted_at IS NULL
       AND migration.expires_at <= ?
       AND NOT EXISTS (
         SELECT 1 FROM relay_assignment_activity_leases target_control
         WHERE target_control.user_id = migration.user_id
           AND target_control.relay_host_id = migration.relay_host_id
           AND target_control.cell_id = migration.target_cell_id
           AND target_control.activity_kind = 'control'
           AND target_control.activity_id NOT LIKE 'control-pending:%'
       )
     GROUP BY migration.source_cell_id, migration.target_cell_id
     ORDER BY migration.source_cell_id, migration.target_cell_id`,
		[]any{now, abandonedBefore, abandonedBefore, now})
	if err != nil {
		return RegisteredMigrationInventory{}, err
	}
	inactiveByPair := make(map[string]database.SqlRow, len(inactiveRows))
	for _, row := range inactiveRows {
		key := sqlText(row, "source_cell_id") + "\x00" + sqlText(row, "target_cell_id")
		inactiveByPair[key] = row
	}
	inventory := RegisteredMigrationInventory{Pairs: make([]RegisteredMigrationPair, 0, len(openRows))}
	for _, row := range openRows {
		sourceCellID := sqlText(row, "source_cell_id")
		targetCellID := sqlText(row, "target_cell_id")
		inactive := inactiveByPair[sourceCellID+"\x00"+targetCellID]
		pair := RegisteredMigrationPair{
			SourceCellID: sourceCellID,
			TargetCellID: targetCellID,
			Open:         sqlInt(row, "open"),
			Inactive:     inventoryInteger(inactive, "inactive"),
			Abandoned:    inventoryInteger(inactive, "abandoned"),
		}
		inventory.Open += pair.Open
		inventory.Inactive += pair.Inactive
		inventory.Abandoned += pair.Abandoned
		inventory.Pairs = append(inventory.Pairs, pair)
	}
	return inventory, nil
}

// FormatRegisteredMigrationInventory renders the log lines.
func FormatRegisteredMigrationInventory(inventory RegisteredMigrationInventory) []string {
	lines := []string{fmt.Sprintf(
		"[orca-relay] migration inventory open=%d expiredRegisteredInactive=%d abandonedRegistered=%d",
		inventory.Open, inventory.Inactive, inventory.Abandoned)}
	for _, pair := range inventory.Pairs {
		lines = append(lines, fmt.Sprintf(
			"[orca-relay] migration pair sourceCellId=%s targetCellId=%s open=%d expiredRegisteredInactive=%d abandoned=%d",
			pair.SourceCellID, pair.TargetCellID, pair.Open, pair.Inactive, pair.Abandoned))
	}
	return lines
}

func inventoryInteger(row database.SqlRow, column string) int64 {
	if row == nil {
		return 0
	}
	value, ok := integerValue(row[column])
	if !ok {
		return 0
	}
	return value
}
