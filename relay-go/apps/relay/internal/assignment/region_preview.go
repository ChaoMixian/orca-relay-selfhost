package assignment

// Port of cloud/apps/relay/src/assignment/regional-rehome/region-correction-preview.ts.

import (
	"context"
	"fmt"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// PreviewRegionalRehomeEligibilityInput is the preview input.
type PreviewRegionalRehomeEligibilityInput struct {
	Database            database.RelayDatabase
	Now                 int64
	HeartbeatTTLMs      int64
	CohortPercent       int64
	GlobalSafetyFailure *string
	DirectorRegion      *relaycontract.RelayRegion
	ConnectionHeadroom  map[string]bool
	CellIsClean         func(safety *database.SqlRow, runtime database.SqlRow, now int64) bool
}

// PreviewRegionalRehomeEligibility mirrors the TS preview.
func PreviewRegionalRehomeEligibility(ctx context.Context, input PreviewRegionalRehomeEligibilityInput) (RegionCorrectionPreview, error) {
	now := input.Now
	hosts, err := input.Database.Query(ctx,
		`SELECT assignment.cell_id, assignment.assignment_epoch,
      decision.generation, decision.assignment_epoch AS decision_epoch, decision.expires_at,
      decision.incumbent_region, decision.preferred_region, decision.outcome, decision.policy_version,
      decision.observed_at, decision.cohort_bucket,
      (SELECT MAX(attempt.created_at) FROM relay_region_rehome_attempts attempt
       WHERE attempt.user_id = assignment.user_id AND attempt.relay_host_id = assignment.relay_host_id) AS last_attempt_at,
      (SELECT COUNT(*) FROM relay_assignment_migrations migration
       WHERE migration.user_id = assignment.user_id AND migration.relay_host_id = assignment.relay_host_id
         AND migration.completed_at IS NULL AND migration.aborted_at IS NULL) AS open_migrations,
      (SELECT COALESCE(SUM(lease.request_units),0) FROM relay_assignment_activity_leases lease
       WHERE lease.user_id = assignment.user_id AND lease.relay_host_id = assignment.relay_host_id
         AND lease.cell_id = assignment.cell_id) AS source_units,
      (SELECT COUNT(*) FROM relay_control_capabilities host_capability
       JOIN relay_assignment_activity_leases lease ON lease.user_id = host_capability.user_id
         AND lease.relay_host_id = host_capability.relay_host_id AND lease.activity_id = host_capability.activity_id
       JOIN relay_cell_runtime runtime ON runtime.cell_id = host_capability.cell_id
         AND runtime.cell_incarnation = host_capability.cell_incarnation
       WHERE host_capability.user_id = assignment.user_id AND host_capability.relay_host_id = assignment.relay_host_id
         AND host_capability.cell_id = assignment.cell_id AND host_capability.assignment_epoch = assignment.assignment_epoch
         AND host_capability.idle_regional_rehome = 1 AND lease.activity_kind = 'control'
         AND lease.activity_id NOT LIKE 'control-pending:%' AND lease.expires_at > ?
         AND lease.updated_at >= runtime.started_at) AS capable_controls
      FROM relay_assignments assignment LEFT JOIN relay_region_decisions decision
        ON decision.user_id = assignment.user_id AND decision.relay_host_id = assignment.relay_host_id`,
		[]any{now})
	if err != nil {
		return RegionCorrectionPreview{}, err
	}
	cells, err := input.Database.Query(ctx, `SELECT cell.*, region.region, admission.admission_state FROM relay_cells cell
      LEFT JOIN relay_cell_regions region ON region.cell_id = cell.cell_id
      LEFT JOIN relay_cell_admission admission ON admission.cell_id = cell.cell_id`, nil)
	if err != nil {
		return RegionCorrectionPreview{}, err
	}
	runtimeRows, err := input.Database.Query(ctx, `SELECT * FROM relay_cell_runtime`, nil)
	if err != nil {
		return RegionCorrectionPreview{}, err
	}
	capabilityRows, err := input.Database.Query(ctx, `SELECT * FROM relay_cell_capabilities`, nil)
	if err != nil {
		return RegionCorrectionPreview{}, err
	}
	safetyRows, err := input.Database.Query(ctx, `SELECT * FROM relay_cell_rehome_safety`, nil)
	if err != nil {
		return RegionCorrectionPreview{}, err
	}
	controls, err := input.Database.Query(ctx, `SELECT * FROM relay_region_rehome_control WHERE control_id = 'global'`, nil)
	if err != nil {
		return RegionCorrectionPreview{}, err
	}
	migrations, err := input.Database.Query(ctx,
		`SELECT COUNT(*) AS count FROM relay_assignment_migrations WHERE completed_at IS NULL AND aborted_at IS NULL`, nil)
	if err != nil {
		return RegionCorrectionPreview{}, err
	}
	aborts, err := input.Database.Query(ctx,
		`SELECT COALESCE(abort_reason, 'unattributed') AS reason, COUNT(*) AS count
         FROM relay_region_rehome_attempts WHERE aborted_at >= ?
         GROUP BY COALESCE(abort_reason, 'unattributed')`, []any{now - regionalRehomeAbortReportWindowMS})
	if err != nil {
		return RegionCorrectionPreview{}, err
	}
	byCell := func(rows []database.SqlRow) map[string]database.SqlRow {
		result := make(map[string]database.SqlRow, len(rows))
		for _, row := range rows {
			result[sqlText(row, "cell_id")] = row
		}
		return result
	}
	runtimes := byCell(runtimeRows)
	capabilities := byCell(capabilityRows)
	safety := byCell(safetyRows)
	inventory := byCell(cells)
	var control *database.SqlRow
	if len(controls) > 0 {
		control = &controls[0]
	}
	cooldown := databaseIntOr(control, "host_cooldown_ms", database.RegionalRehomeDefaultHostCooldownMS)
	maxAge := databaseIntOr(control, "preference_max_age_ms", RegionDecisionTTLMS)
	openMigrations := int64(0)
	if len(migrations) > 0 {
		openMigrations = sqlInt(migrations[0], "count")
	}
	counts := make(map[string]int64)
	count := func(reason string) { counts[reason]++ }
	available := func(cell database.SqlRow) bool {
		cellID := sqlText(cell, "cell_id")
		runtime, hasRuntime := runtimes[cellID]
		capability, hasCapability := capabilities[cellID]
		return sqlInt(cell, "enabled") == 1 &&
			cell["admission_state"] == "general" &&
			cell["region"] != nil &&
			hasRuntime &&
			sqlInt(runtime, "ready") == 1 &&
			sqlInt(runtime, "last_heartbeat_at") > now-input.HeartbeatTTLMs &&
			hasCapability &&
			sqlText(capability, "cell_incarnation") == sqlText(runtime, "cell_incarnation") &&
			sqlInt(capability, "regional_rehome_protocol") >= 3
	}
	for _, host := range hosts {
		var reason string
		source, hasSource := inventory[sqlText(host, "cell_id")]
		switch {
		case host["generation"] == nil:
			reason = "no-verified-decision"
		case sqlInt(host, "expires_at") <= now || sqlInt(host, "observed_at") < now-maxAge:
			reason = "expired"
		case sqlInt(host, "decision_epoch") != sqlInt(host, "assignment_epoch") ||
			host["incumbent_region"] != source["region"]:
			reason = "basis-changed"
		case host["outcome"] != "conclusive" || sqlInt(host, "policy_version") != 1 || host["preferred_region"] == nil:
			reason = "inconclusive-or-insufficient-improvement"
		case sqlInt(host, "cohort_bucket") >= input.CohortPercent:
			reason = "outside-cohort"
		case sqlInt(host, "open_migrations") > 0:
			reason = "migration-open"
		case host["last_attempt_at"] != nil && sqlInt(host, "last_attempt_at") > now-cooldown:
			reason = "host-cooldown"
		case !hasSource || !available(source):
			reason = "source-ineligible"
		case sqlInt(host, "capable_controls") == 0:
			reason = "source-control-unsupported-or-inactive"
		case !input.CellIsClean(cellSafetyPointer(safety, sqlText(host, "cell_id")), runtimes[sqlText(host, "cell_id")], now):
			reason = "source-unclean"
		case !RehomeSourceRegionAllowed(sqlText(source, "region"), input.DirectorRegion):
			reason = "source-outside-director-region"
		}
		if reason != "" {
			count(reason)
			continue
		}
		preferred := sqlText(host, "preferred_region")
		targets := make([]database.SqlRow, 0)
		for _, cell := range cells {
			if sqlText(cell, "cell_id") != sqlText(host, "cell_id") &&
				cell["region"] == preferred && available(cell) {
				targets = append(targets, cell)
			}
		}
		clean := make([]database.SqlRow, 0)
		for _, cell := range targets {
			if input.CellIsClean(cellSafetyPointer(safety, sqlText(cell, "cell_id")), runtimes[sqlText(cell, "cell_id")], now) {
				clean = append(clean, cell)
			}
		}
		capacity := make([]database.SqlRow, 0)
		for _, cell := range clean {
			hasHeadroom := true
			if value, present := input.ConnectionHeadroom[sqlText(cell, "cell_id")]; present {
				hasHeadroom = value
			}
			if hasHeadroom && sqlInt(cell, "reserved_requests")+sqlInt(host, "source_units")+1 <= sqlInt(cell, "capacity_requests") {
				capacity = append(capacity, cell)
			}
		}
		switch {
		case len(targets) == 0:
			count("no-eligible-target")
		case len(clean) == 0:
			count("target-unclean")
		case len(capacity) == 0:
			count("no-target-headroom")
		case input.GlobalSafetyFailure != nil:
			count("global-safety-blocked")
		case openMigrations >= RegionalRehomeConcurrentLimit:
			count("concurrent-migration-cap")
		default:
			count(fmt.Sprintf("eligible:%s-to-%s", host["incumbent_region"], host["preferred_region"]))
		}
	}
	aborted := make(map[string]int64, len(aborts))
	for _, row := range aborts {
		aborted[sqlText(row, "reason")] = sqlInt(row, "count")
	}
	enabled := false
	if control != nil {
		enabled = databaseIntOr(control, "enabled", 0) == 1
	}
	slots := RegionalRehomeConcurrentLimit - openMigrations
	if slots < 0 {
		slots = 0
	}
	return RegionCorrectionPreview{
		ObservedAt:              now,
		NewClaimsEnabled:        enabled,
		CohortPercent:           input.CohortPercent,
		OpenMigrations:          openMigrations,
		AvailableMigrationSlots: slots,
		GlobalSafetyFailure:     input.GlobalSafetyFailure,
		Counts:                  counts,
		AbortedLast24Hours:      aborted,
	}, nil
}

func cellSafetyPointer(rows map[string]database.SqlRow, cellID string) *database.SqlRow {
	row, present := rows[cellID]
	if !present {
		return nil
	}
	value := row
	return &value
}

// databaseIntOr reads an integer from an optional row with a default.
func databaseIntOr(row *database.SqlRow, field string, fallback int64) int64 {
	if row == nil {
		return fallback
	}
	value, ok := integerValue((*row)[field])
	if !ok {
		return fallback
	}
	return value
}
