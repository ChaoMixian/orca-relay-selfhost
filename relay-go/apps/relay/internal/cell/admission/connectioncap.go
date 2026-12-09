package admission

// Port of cloud/apps/relay/src/cell/admission/cell-connection-cap.ts.

import (
	"context"
	"encoding/json"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// EFFECTIVE_HARD_CAP_SQL: during resize, placement uses min(configured,
// reported) to avoid phantom seats; unstamped NULL reports take configured cap
// via ELSE.
const EFFECTIVE_HARD_CAP_SQL = `(CASE WHEN limits.reported_hard_cap < limits.hard_cap
  THEN limits.reported_hard_cap ELSE limits.hard_cap END)`

// CONNECTION_CAP_COLUMNS_SQL is the column list for readers that report the
// cap; requires the table aliased as `limits`.
const CONNECTION_CAP_COLUMNS_SQL = `limits.hard_cap AS configured_hard_cap,
  limits.reported_hard_cap, ` + EFFECTIVE_HARD_CAP_SQL + ` AS effective_hard_cap,
  limits.unobserved_bound`

// CellConnectionCap is the derived cap shape.
type CellConnectionCap struct {
	// HardCap is configured on the director; old scripts read this field, so its
	// meaning is fixed.
	HardCap                 int64
	ReportedHardCap         *int64
	EffectiveHardCap        int64
	ControlRebindReserve    int64
	OrdinaryConnectionLimit int64
	UnobservedBound         int64
	NormalAdmissionPause    int64
}

// ReadCellConnectionCap derives the cap. Derived limits follow the effective
// cap: a same-cap job counting free slots from them must not count a raise the
// cell has not taken yet.
func ReadCellConnectionCap(row database.SqlRow) CellConnectionCap {
	effectiveHardCap := capInteger(row, "effective_hard_cap")
	unobservedBound := capInteger(row, "unobserved_bound")
	ordinaryConnectionLimit := effectiveHardCap - relaycontract.RELAY_ADMISSION_BUDGETS.ReservedHostControls
	var reported *int64
	if value, present := row["reported_hard_cap"]; present && value != nil {
		reportedValue := capInteger(row, "reported_hard_cap")
		reported = &reportedValue
	}
	return CellConnectionCap{
		HardCap:                 capInteger(row, "configured_hard_cap"),
		ReportedHardCap:         reported,
		EffectiveHardCap:        effectiveHardCap,
		ControlRebindReserve:    relaycontract.RELAY_ADMISSION_BUDGETS.ReservedHostControls,
		OrdinaryConnectionLimit: ordinaryConnectionLimit,
		UnobservedBound:         unobservedBound,
		NormalAdmissionPause:    ordinaryConnectionLimit - unobservedBound,
	}
}

// ReportedHardCapWithinLimit: the reported cap may lag below configured, never
// exceed it; unobserved bound must match placement's ceiling exactly. Returns
// nil for invalid reports.
func ReportedHardCapWithinLimit(limit database.SqlRow, report struct {
	ConnectionHardCap         *int64
	ConnectionUnobservedBound *int64
}) *int64 {
	if report.ConnectionHardCap == nil ||
		*report.ConnectionHardCap > capInteger(limit, "hard_cap") ||
		report.ConnectionUnobservedBound == nil ||
		*report.ConnectionUnobservedBound != capInteger(limit, "unobserved_bound") {
		return nil
	}
	return report.ConnectionHardCap
}

// LockCellConnectionLimit is the heartbeat's row read, locked so the report it
// records cannot race a configuration write.
func LockCellConnectionLimit(ctx context.Context, transaction database.RelayDatabase, cellID string) (*database.SqlRow, error) {
	rows, err := transaction.QueryLocked(ctx,
		`SELECT limits.hard_cap, limits.unobserved_bound, limits.reported_hard_cap
       FROM relay_cell_connection_limits limits WHERE limits.cell_id = ?`,
		[]any{cellID}, database.RelayLockOptions{})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0], nil
}

// RecordReportedHardCap is written only on change: steady heartbeats leave the
// row untouched.
func RecordReportedHardCap(ctx context.Context, transaction database.RelayDatabase, limit database.SqlRow, cellID string, reportedHardCap int64) error {
	if stored, present := limit["reported_hard_cap"]; present && stored != nil {
		if capInteger(limit, "reported_hard_cap") == reportedHardCap {
			return nil
		}
	}
	if _, err := transaction.Query(ctx,
		`UPDATE relay_cell_connection_limits SET reported_hard_cap = ? WHERE cell_id = ?`,
		[]any{reportedHardCap, cellID}); err != nil {
		return err
	}
	configuredHardCap := capInteger(limit, "hard_cap")
	// A cell left below its configured cap (wrong image or env) is otherwise
	// silent.
	if reportedHardCap < configuredHardCap {
		logWarnJSON(map[string]any{
			"event":             "orca_relay_cell_reported_cap_below_configured",
			"cellId":            cellID,
			"reportedHardCap":   reportedHardCap,
			"configuredHardCap": configuredHardCap,
		})
	}
	return nil
}

// RelayCellConfig mirrors the config cell entry used by startup reconciliation
// and connection limits.
type RelayCellConfig struct {
	ID                        string
	URL                       string
	CapacityRequests          int64
	Region                    *relaycontract.RelayRegion
	InitiallyEnabled          *bool
	ConnectionHardCap         *int64
	ConnectionUnobservedBound *int64
}

// WriteCellConnectionLimit: cap-only changes preserve reports/telemetry; seed
// missing legacy reports from the old cap so raises wait for heartbeat. Bound
// changes retain the fail-closed reset.
func WriteCellConnectionLimit(ctx context.Context, transaction database.RelayDatabase, cell RelayCellConfig, now int64) error {
	hardCap := cell.ConnectionHardCap
	unobservedBound := cell.ConnectionUnobservedBound
	// An uncapped config leaves any existing row alone, as before.
	if hardCap == nil || unobservedBound == nil {
		return nil
	}
	currentRows, err := transaction.QueryLocked(ctx,
		`SELECT hard_cap, unobserved_bound FROM relay_cell_connection_limits WHERE cell_id = ?`,
		[]any{cell.ID}, database.RelayLockOptions{})
	if err != nil {
		return err
	}
	var current *database.SqlRow
	if len(currentRows) > 0 {
		current = &currentRows[0]
	}
	capOnlyChange := current != nil &&
		capInteger(*current, "unobserved_bound") == *unobservedBound &&
		capInteger(*current, "hard_cap") != *hardCap
	if capOnlyChange {
		_, err := transaction.Query(ctx,
			`UPDATE relay_cell_connection_limits
       SET hard_cap = ?, reported_hard_cap = COALESCE(reported_hard_cap, hard_cap), updated_at = ?
       WHERE cell_id = ?`, []any{*hardCap, now, cell.ID})
		return err
	}
	if _, err := transaction.Query(ctx,
		`INSERT INTO relay_cell_connection_limits
     (cell_id, hard_cap, unobserved_bound, updated_at)
     VALUES (?, ?, ?, ?)
     ON CONFLICT (cell_id) DO UPDATE SET
       hard_cap = excluded.hard_cap,
       unobserved_bound = excluded.unobserved_bound,
       updated_at = excluded.updated_at`,
		[]any{cell.ID, *hardCap, *unobservedBound, now}); err != nil {
		return err
	}
	boundChanged := current != nil && capInteger(*current, "unobserved_bound") != *unobservedBound
	if boundChanged {
		if _, err := transaction.Query(ctx, `DELETE FROM relay_cell_connection_snapshots WHERE cell_id = ?`, []any{cell.ID}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx, `DELETE FROM relay_cell_connection_runtime WHERE cell_id = ?`, []any{cell.ID}); err != nil {
			return err
		}
	}
	return nil
}

func capInteger(row database.SqlRow, field string) int64 {
	value, present := row[field]
	if !present {
		panic("invalid_" + field)
	}
	parsed, ok := integerValue(value)
	if !ok {
		panic("invalid_" + field)
	}
	if parsed < -maxSafeInteger || parsed > maxSafeInteger {
		panic("invalid_" + field)
	}
	return parsed
}

func logWarnJSON(fields map[string]any) {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	println(string(encoded))
}
