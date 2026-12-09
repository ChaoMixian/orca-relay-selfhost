package assignment

// Port of cloud/apps/relay/src/assignment/assignment-inventory-snapshot.ts.

import (
	"context"
	"fmt"
	"strconv"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// CellInventorySnapshotRow is one cell's inventory row.
type CellInventorySnapshotRow struct {
	CellID           string
	Region           relaycontract.RelayRegion
	AdmissionState   string
	Enabled          bool
	CapacityRequests int64
	ReservedRequests int64
	RuntimeReady     *bool
	HeartbeatAgeMs   *int64
}

// AssignmentInventorySnapshot is the full inventory snapshot.
type AssignmentInventorySnapshot struct {
	Cells                  []CellInventorySnapshotRow
	ActivityLeases         ActivityLeaseInventory
	ConnectionReservations ConnectionReservationInventory
	RegionalRehomes        RegionalRehomeInventory
}

// ActivityLeaseInventory is the lease aggregate.
type ActivityLeaseInventory struct {
	Total        int64
	Expired      int64
	RequestUnits int64
}

// ConnectionReservationInventory is the reservation aggregate.
type ConnectionReservationInventory struct {
	Outstanding     int64
	LateArrivalDebt int64
}

// RegionalRehomeInventory is the regional rehome aggregate.
type RegionalRehomeInventory struct {
	Active                    int64
	AwaitingReceipt           int64
	TargetRegistered          int64
	CompletedLast24Hours      int64
	AbortedLast24Hours        int64
	HostNotArrivedLast24Hours int64
	OldestActiveAgeMs         *int64
}

// ReadAssignmentInventorySnapshot reads the plain-SELECT snapshot.
func ReadAssignmentInventorySnapshot(ctx context.Context, db database.RelayDatabase, now int64) (AssignmentInventorySnapshot, error) {
	cellRows, err := db.Query(ctx,
		`SELECT cell.cell_id, cell.enabled, cell.capacity_requests, cell.reserved_requests,
            admission.admission_state, region.region,
            runtime.ready AS runtime_ready, runtime.last_heartbeat_at AS runtime_heartbeat_at
     FROM relay_cells cell
     LEFT JOIN relay_cell_admission admission ON admission.cell_id = cell.cell_id
     LEFT JOIN relay_cell_regions region ON region.cell_id = cell.cell_id
     LEFT JOIN relay_cell_runtime runtime ON runtime.cell_id = cell.cell_id
     ORDER BY cell.cell_id ASC`, nil)
	if err != nil {
		return AssignmentInventorySnapshot{}, err
	}
	leaseRows, err := db.Query(ctx,
		`SELECT COUNT(*) AS total,
              COALESCE(SUM(CASE WHEN expires_at <= ? THEN 1 ELSE 0 END), 0) AS expired,
              COALESCE(SUM(request_units), 0) AS request_units
       FROM relay_assignment_activity_leases`, []any{now})
	if err != nil {
		return AssignmentInventorySnapshot{}, err
	}
	var leaseRow database.SqlRow
	if len(leaseRows) > 0 {
		leaseRow = leaseRows[0]
	}
	reservationRows, err := db.Query(ctx,
		`SELECT COUNT(reservation.reservation_id) AS outstanding,
              COALESCE(SUM(CASE WHEN reservation.state = 'late-arrival-debt'
                                THEN 1 ELSE 0 END), 0) AS late_arrival_debt
       FROM relay_cells cell
       LEFT JOIN relay_control_connection_reservations reservation
         ON reservation.cell_id = cell.cell_id
        AND reservation.state IN ('reserved', 'late-arrival-debt', 'claimed')`, nil)
	if err != nil {
		return AssignmentInventorySnapshot{}, err
	}
	var reservationRow database.SqlRow
	if len(reservationRows) > 0 {
		reservationRow = reservationRows[0]
	}
	regionalRows, err := db.Query(ctx,
		`SELECT
         COALESCE(SUM(CASE WHEN attempt.completed_at IS NULL AND attempt.aborted_at IS NULL
                           THEN 1 ELSE 0 END), 0) AS active,
         COALESCE(SUM(CASE WHEN attempt.completed_at IS NULL AND attempt.aborted_at IS NULL
                                AND attempt.drain_receipt_at IS NULL
                           THEN 1 ELSE 0 END), 0) AS awaiting_receipt,
         COALESCE(SUM(CASE WHEN attempt.completed_at IS NULL AND attempt.aborted_at IS NULL
                                AND migration.target_registered_at IS NOT NULL
                           THEN 1 ELSE 0 END), 0) AS target_registered,
         COALESCE(SUM(CASE WHEN attempt.completed_at >= ? THEN 1 ELSE 0 END), 0)
           AS completed_last_24_hours,
         COALESCE(SUM(CASE WHEN attempt.aborted_at >= ? THEN 1 ELSE 0 END), 0)
           AS aborted_last_24_hours,
         COALESCE(SUM(CASE WHEN attempt.aborted_at >= ?
                                AND attempt.abort_reason = 'host_not_arrived'
                           THEN 1 ELSE 0 END), 0)
           AS host_not_arrived_last_24_hours,
         MIN(CASE WHEN attempt.completed_at IS NULL AND attempt.aborted_at IS NULL
                  THEN attempt.created_at END) AS oldest_active_at
       FROM relay_region_rehome_attempts attempt
       LEFT JOIN relay_assignment_migrations migration
         ON migration.user_id = attempt.user_id
        AND migration.relay_host_id = attempt.relay_host_id
        AND migration.assignment_epoch = attempt.assignment_epoch`,
		[]any{
			now - regionalRehomeAbortReportWindowMS,
			now - regionalRehomeAbortReportWindowMS,
			now - regionalRehomeAbortReportWindowMS,
		})
	if err != nil {
		return AssignmentInventorySnapshot{}, err
	}
	var regionalRow database.SqlRow
	if len(regionalRows) > 0 {
		regionalRow = regionalRows[0]
	}
	oldestActiveAt := optionalSQLInt(regionalRow, "oldest_active_at")
	snapshot := AssignmentInventorySnapshot{
		Cells: make([]CellInventorySnapshotRow, 0, len(cellRows)),
		ActivityLeases: ActivityLeaseInventory{
			Total:        asSnapshotInteger(leaseRow, "total"),
			Expired:      asSnapshotInteger(leaseRow, "expired"),
			RequestUnits: asSnapshotInteger(leaseRow, "request_units"),
		},
		ConnectionReservations: ConnectionReservationInventory{
			Outstanding:     asSnapshotInteger(reservationRow, "outstanding"),
			LateArrivalDebt: asSnapshotInteger(reservationRow, "late_arrival_debt"),
		},
		RegionalRehomes: RegionalRehomeInventory{
			Active:                    asSnapshotInteger(regionalRow, "active"),
			AwaitingReceipt:           asSnapshotInteger(regionalRow, "awaiting_receipt"),
			TargetRegistered:          asSnapshotInteger(regionalRow, "target_registered"),
			CompletedLast24Hours:      asSnapshotInteger(regionalRow, "completed_last_24_hours"),
			AbortedLast24Hours:        asSnapshotInteger(regionalRow, "aborted_last_24_hours"),
			HostNotArrivedLast24Hours: asSnapshotInteger(regionalRow, "host_not_arrived_last_24_hours"),
		},
	}
	if oldestActiveAt != nil {
		age := now - *oldestActiveAt
		snapshot.RegionalRehomes.OldestActiveAgeMs = &age
	}
	for _, row := range cellRows {
		region := relaycontract.RELAY_DEFAULT_REGION
		if value := optionalSQLText(row, "region"); value != nil {
			region = relaycontract.RelayRegion(*value)
		}
		admissionState := "unset"
		if value := optionalSQLText(row, "admission_state"); value != nil {
			admissionState = *value
		}
		var runtimeReady *bool
		if value, present := row["runtime_ready"]; present && value != nil {
			ready := asSnapshotInteger(row, "runtime_ready") == 1
			runtimeReady = &ready
		}
		var heartbeatAge *int64
		if value, present := row["runtime_heartbeat_at"]; present && value != nil {
			age := now - asSnapshotInteger(row, "runtime_heartbeat_at")
			heartbeatAge = &age
		}
		snapshot.Cells = append(snapshot.Cells, CellInventorySnapshotRow{
			CellID:           asSnapshotText(row, "cell_id"),
			Region:           region,
			AdmissionState:   admissionState,
			Enabled:          asSnapshotInteger(row, "enabled") == 1,
			CapacityRequests: asSnapshotInteger(row, "capacity_requests"),
			ReservedRequests: asSnapshotInteger(row, "reserved_requests"),
			RuntimeReady:     runtimeReady,
			HeartbeatAgeMs:   heartbeatAge,
		})
	}
	return snapshot, nil
}

// FormatAssignmentInventorySnapshot renders the log lines.
func FormatAssignmentInventorySnapshot(snapshot AssignmentInventorySnapshot) []string {
	lines := make([]string, 0, len(snapshot.Cells)+2)
	for _, cell := range snapshot.Cells {
		ready := "none"
		if cell.RuntimeReady != nil {
			ready = strconv.FormatBool(*cell.RuntimeReady)
		}
		heartbeatAge := "none"
		if cell.HeartbeatAgeMs != nil {
			heartbeatAge = strconv.FormatInt(*cell.HeartbeatAgeMs, 10)
		}
		lines = append(lines, fmt.Sprintf("[orca-relay] cell inventory cellId=%s region=%s admission=%s enabled=%t capacity=%d reserved=%d ready=%s heartbeatAgeMs=%s",
			cell.CellID, cell.Region, cell.AdmissionState, cell.Enabled, cell.CapacityRequests, cell.ReservedRequests, ready, heartbeatAge))
	}
	lines = append(lines, fmt.Sprintf("[orca-relay] lease inventory leases=%d expiredLeases=%d leaseRequestUnits=%d outstandingReservations=%d lateArrivalDebt=%d",
		snapshot.ActivityLeases.Total, snapshot.ActivityLeases.Expired, snapshot.ActivityLeases.RequestUnits,
		snapshot.ConnectionReservations.Outstanding, snapshot.ConnectionReservations.LateArrivalDebt))
	oldest := "none"
	if snapshot.RegionalRehomes.OldestActiveAgeMs != nil {
		oldest = strconv.FormatInt(*snapshot.RegionalRehomes.OldestActiveAgeMs, 10)
	}
	lines = append(lines, fmt.Sprintf("[orca-relay] regional rehome inventory active=%d awaitingReceipt=%d targetRegistered=%d completedLast24Hours=%d abortedLast24Hours=%d hostNotArrivedLast24Hours=%d oldestActiveAgeMs=%s",
		snapshot.RegionalRehomes.Active, snapshot.RegionalRehomes.AwaitingReceipt, snapshot.RegionalRehomes.TargetRegistered,
		snapshot.RegionalRehomes.CompletedLast24Hours, snapshot.RegionalRehomes.AbortedLast24Hours,
		snapshot.RegionalRehomes.HostNotArrivedLast24Hours, oldest))
	return lines
}

func asSnapshotText(row database.SqlRow, column string) string {
	if row == nil {
		return ""
	}
	if value, present := row[column]; present && value != nil {
		switch typed := value.(type) {
		case string:
			return typed
		case []byte:
			return string(typed)
		default:
			return fmt.Sprint(typed)
		}
	}
	return ""
}

func asSnapshotInteger(row database.SqlRow, column string) int64 {
	if row == nil {
		return 0
	}
	if value, present := row[column]; present && value != nil {
		if result, ok := integerValue(value); ok {
			return result
		}
	}
	return 0
}
