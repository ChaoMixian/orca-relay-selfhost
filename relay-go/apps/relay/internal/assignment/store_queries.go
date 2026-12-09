package assignment

// Reader/query methods from assignment-store.ts.

import (
	"context"
	"errors"
	"sort"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// Resolve resolves a host, optionally classifying home roll isolation.
func (s *RelayAssignmentStore) Resolve(ctx context.Context, identity AssignmentIdentity, classifyHomeRollIsolation bool) (*ResolvedRelayAssignment, error) {
	extra := ""
	if classifyHomeRollIsolation {
		extra = `, home_admission.admission_state AS home_admission_state,
         home_admission.roll_isolated_at AS home_roll_isolated_at,
         CASE WHEN home_admission.roll_isolated_at IS NULL THEN 0
           WHEN EXISTS (
             SELECT 1 FROM relay_assignment_migrations migration
             WHERE migration.user_id = assignment.user_id
               AND migration.relay_host_id = assignment.relay_host_id
               AND migration.completed_at IS NULL AND migration.aborted_at IS NULL
           ) THEN 1 ELSE 0 END AS home_open_migrations`
	}
	join := ""
	if classifyHomeRollIsolation {
		join = `
       LEFT JOIN relay_cell_admission home_admission
         ON home_admission.cell_id = assignment.cell_id`
	}
	rows, err := s.database.Query(ctx,
		`SELECT assignment.*, cell.cell_url, region.region`+extra+`
       FROM relay_assignments assignment
       JOIN relay_cells cell ON cell.cell_id = assignment.cell_id
       LEFT JOIN relay_cell_regions region ON region.cell_id = cell.cell_id`+join+`
       WHERE assignment.user_id = ? AND assignment.relay_host_id = ?`,
		[]any{identity.UserID, identity.RelayHostID})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	row := rows[0]
	now := s.now()
	cellID := sqlText(row, "cell_id")
	if s.requireLiveCells {
		live, err := s.cellIsLive(ctx, s.database, cellID, now)
		if err != nil {
			return nil, err
		}
		if !live {
			return nil, nil
		}
	}
	region := relaycontract.RELAY_DEFAULT_REGION
	if value, err := optionalRelayRegion(row, "region"); err != nil {
		return nil, err
	} else if value != nil {
		region = *value
	}
	assignment := ResolvedRelayAssignment{RelayAssignment: RelayAssignment{
		UserID: identity.UserID, RelayHostID: identity.RelayHostID,
		CellID: cellID, CellURL: sqlText(row, "cell_url"), Region: &region,
		AssignmentEpoch: sqlInt(row, "assignment_epoch"),
		LeaseExpiresAt:  sqlInt(row, "lease_expires_at"),
	}}
	if classifyHomeRollIsolation {
		stateValue, present := row["home_admission_state"]
		if present && isCellAdmissionState(stateValue) {
			state, enumErr := parseCellAdmissionState(stateValue.(string))
			if enumErr == nil {
				pinned := &pinnedCellAdmissionValue{state: state, rollIsolatedAt: optionalSQLInt(row, "home_roll_isolated_at")}
				openMigrations := optionalSQLInt(row, "home_open_migrations")
				if sqlInt(row, "migration_leases") == 0 &&
					(openMigrations == nil || *openMigrations == 0) &&
					rollIsolationIsCurrent(pinned, now) {
					assignment.HomeCellRollIsolated = true
				}
			}
		}
	}
	return &assignment, nil
}

func (s *RelayAssignmentStore) cellRegion(ctx context.Context, db database.RelayDatabase, cellID string) (relaycontract.RelayRegion, error) {
	rows, err := db.Query(ctx, `SELECT region FROM relay_cell_regions WHERE cell_id = ?`, []any{cellID})
	if err != nil {
		return "", err
	}
	if len(rows) == 0 {
		return relaycontract.RELAY_DEFAULT_REGION, nil
	}
	return relayRegion(rows[0], "region")
}

func (s *RelayAssignmentStore) recordRegionPreference(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, preferredRegion *relaycontract.RelayRegion, observedAt int64) error {
	if preferredRegion == nil {
		return nil
	}
	_, err := db.Query(ctx,
		`INSERT INTO relay_assignment_region_preferences
       (user_id, relay_host_id, preferred_region, observed_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT (user_id, relay_host_id) DO UPDATE SET
         preferred_region = CASE
           WHEN excluded.observed_at >= relay_assignment_region_preferences.observed_at
             THEN excluded.preferred_region
           ELSE relay_assignment_region_preferences.preferred_region
         END,
         observed_at = CASE
           WHEN excluded.observed_at >= relay_assignment_region_preferences.observed_at
             THEN excluded.observed_at
           ELSE relay_assignment_region_preferences.observed_at
         END`,
		[]any{identity.UserID, identity.RelayHostID, string(*preferredRegion), observedAt})
	return err
}

func (s *RelayAssignmentStore) connectionHeadroomByCell(ctx context.Context, db database.RelayDatabase, cellID *string) (map[string]bool, error) {
	now := s.now()
	query := AssignmentConnectionHeadroomQuery
	params := []any{}
	if cellID != nil {
		query += " WHERE limits.cell_id = ?"
		params = []any{*cellID}
	}
	rows, err := db.Query(ctx, query, params)
	if err != nil {
		return nil, err
	}
	result := make(map[string]bool, len(rows))
	for _, row := range rows {
		heartbeat := optionalSQLInt(row, "last_heartbeat_at")
		currentIncarnation := optionalSQLText(row, "current_incarnation")
		connectionIncarnation := optionalSQLText(row, "connection_incarnation")
		hasFreshTelemetry := heartbeat != nil && *heartbeat > now-s.heartbeatTTLMs &&
			sameOptionalString(connectionIncarnation, currentIncarnation)
		hasHeadroom := hasFreshTelemetry &&
			sqlInt(row, "enforced_connection_units")+
				sqlInt(row, "outstanding_reservations")+
				sqlInt(row, "unobserved_bound") <
				sqlInt(row, "effective_hard_cap")-relaycontract.RELAY_ADMISSION_BUDGETS.ReservedHostControls
		result[sqlText(row, "cell_id")] = hasHeadroom
	}
	return result, nil
}

func (s *RelayAssignmentStore) cellHasConnectionHeadroom(ctx context.Context, db database.RelayDatabase, cellID string) (bool, error) {
	values, err := s.connectionHeadroomByCell(ctx, db, &cellID)
	if err != nil {
		return false, err
	}
	value, present := values[cellID]
	// An absent row has no configured limit, so headroom is unconstrained.
	return !present || value, nil
}

// SeatFeedCells returns every non-edge cell for the seat feed.
func (s *RelayAssignmentStore) SeatFeedCells(ctx context.Context) ([]SeatFeedCell, error) {
	now := s.now()
	rows, err := s.database.Query(ctx,
		`SELECT cell.cell_id, cell.cell_url, cell.capacity_requests, region.region,
              admission.admission_state, admission.roll_isolated_at, runtime.ready,
              runtime.last_heartbeat_at, runtime.cell_incarnation
       FROM relay_cells cell
       LEFT JOIN relay_cell_regions region ON region.cell_id = cell.cell_id
       LEFT JOIN relay_cell_admission admission ON admission.cell_id = cell.cell_id
       LEFT JOIN relay_cell_runtime runtime ON runtime.cell_id = cell.cell_id
       WHERE cell.cell_id <> ?
       ORDER BY cell.cell_id ASC`, []any{EdgeCellID})
	if err != nil {
		return nil, err
	}
	cells := make([]SeatFeedCell, 0, len(rows))
	for _, row := range rows {
		lastHeartbeatAt := optionalSQLInt(row, "last_heartbeat_at")
		var heartbeatExpiresAt *int64
		if !s.requireLiveCells {
			value := maxSafeInteger
			heartbeatExpiresAt = &value
		} else if ready := optionalSQLInt(row, "ready"); ready != nil && *ready == 1 && lastHeartbeatAt != nil {
			value := *lastHeartbeatAt + s.heartbeatTTLMs
			heartbeatExpiresAt = &value
		}
		region := relaycontract.RELAY_DEFAULT_REGION
		if value, err := optionalRelayRegion(row, "region"); err != nil {
			return nil, err
		} else if value != nil {
			region = *value
		}
		general := optionalSQLText(row, "admission_state") != nil &&
			*optionalSQLText(row, "admission_state") == "general" &&
			optionalSQLInt(row, "roll_isolated_at") == nil &&
			sqlInt(row, "capacity_requests") > 0
		cell := SeatFeedCell{
			CellID:             sqlText(row, "cell_id"),
			CellURL:            sqlText(row, "cell_url"),
			Region:             region,
			HeartbeatExpiresAt: heartbeatExpiresAt,
			RequiredForComplete: heartbeatExpiresAt != nil && *heartbeatExpiresAt > now &&
				sqlInt(row, "capacity_requests") > 0 &&
				optionalSQLInt(row, "roll_isolated_at") == nil,
			General:          &general,
			CapacityRequests: new(int64(sqlInt(row, "capacity_requests"))),
		}
		if incarnation := optionalSQLText(row, "cell_incarnation"); incarnation != nil {
			cell.Incarnation = incarnation
		}
		cells = append(cells, cell)
	}
	return cells, nil
}

// HostWhereabouts returns the host's primary-key row and open migration.
func (s *RelayAssignmentStore) HostWhereabouts(ctx context.Context, identity AssignmentIdentity) (*HostWhereaboutsRow, error) {
	rows, err := s.database.Query(ctx,
		`SELECT cell_id, assignment_epoch, lease_expires_at FROM relay_assignments
         WHERE user_id = ? AND relay_host_id = ?`, []any{identity.UserID, identity.RelayHostID})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	row := rows[0]
	migrations, err := s.database.Query(ctx,
		`SELECT source_cell_id, target_cell_id, previous_epoch, assignment_epoch, expires_at,
              target_registered_at
       FROM relay_assignment_migrations
       WHERE user_id = ? AND relay_host_id = ? AND completed_at IS NULL AND aborted_at IS NULL
       ORDER BY assignment_epoch DESC LIMIT 1`, []any{identity.UserID, identity.RelayHostID})
	if err != nil {
		return nil, err
	}
	result := &HostWhereaboutsRow{
		CellID: sqlText(row, "cell_id"), AssignmentEpoch: sqlInt(row, "assignment_epoch"),
		LeaseExpiresAt: sqlInt(row, "lease_expires_at"),
	}
	if len(migrations) > 0 {
		migration := migrations[0]
		result.OpenMigration = &HostWhereaboutsOpenMigration{
			SourceCellID:       sqlText(migration, "source_cell_id"),
			TargetCellID:       sqlText(migration, "target_cell_id"),
			PreviousEpoch:      sqlInt(migration, "previous_epoch"),
			AssignmentEpoch:    sqlInt(migration, "assignment_epoch"),
			ExpiresAt:          sqlInt(migration, "expires_at"),
			TargetRegisteredAt: optionalSQLInt(migration, "target_registered_at"),
		}
	}
	return result, nil
}

// RegionCatalog returns regions with up to two probe origins.
func (s *RelayAssignmentStore) RegionCatalog(ctx context.Context) ([]RelayRegionCatalogEntry, error) {
	rows, err := s.database.Query(ctx,
		`SELECT cell.cell_id, cell.cell_url, region.region
       FROM relay_cells cell
       LEFT JOIN relay_cell_regions region ON region.cell_id = cell.cell_id
       JOIN relay_cell_admission admission ON admission.cell_id = cell.cell_id
       JOIN relay_cell_runtime runtime ON runtime.cell_id = cell.cell_id
       WHERE cell.enabled = 1
         AND admission.admission_state = 'general'
         AND runtime.ready = ? AND runtime.last_heartbeat_at > ?
       ORDER BY cell.cell_id ASC`, []any{1, s.now() - s.heartbeatTTLMs})
	if err != nil {
		return nil, err
	}
	origins := make(map[relaycontract.RelayRegion][]string)
	for _, row := range rows {
		region := relaycontract.RELAY_DEFAULT_REGION
		if value, err := optionalRelayRegion(row, "region"); err != nil {
			return nil, err
		} else if value != nil {
			region = *value
		}
		current := origins[region]
		if len(current) < 2 {
			origins[region] = append(current, sqlText(row, "cell_url"))
		}
	}
	result := make([]RelayRegionCatalogEntry, 0, len(relaycontract.RELAY_REGIONS))
	for _, region := range relaycontract.RELAY_REGIONS {
		if probeOrigins := origins[region]; len(probeOrigins) > 0 {
			result = append(result, RelayRegionCatalogEntry{Region: region, ProbeOrigins: probeOrigins})
		}
	}
	return result, nil
}

// VerifyCellAssignment verifies a host's assignment.
func (s *RelayAssignmentStore) VerifyCellAssignment(ctx context.Context, input VerifyCellAssignmentInput) (bool, error) {
	rows, err := s.database.Query(ctx,
		`SELECT cell_id, assignment_epoch FROM relay_assignments
       WHERE user_id = ? AND relay_host_id = ?`, []any{input.UserID, input.RelayHostID})
	if err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return input.AllowUnassignedBootstrap && input.AssignmentEpoch == 1, nil
	}
	return sqlText(rows[0], "cell_id") == input.CellID && sqlInt(rows[0], "assignment_epoch") == input.AssignmentEpoch, nil
}

// VerifyCellAssignmentInput is the verification input.
type VerifyCellAssignmentInput struct {
	AssignmentIdentity
	CellID                   string
	AssignmentEpoch          int64
	AllowUnassignedBootstrap bool
}

// CellDeploymentStatus returns per-host counts (refusing reserve cells).
func (s *RelayAssignmentStore) CellDeploymentStatus(ctx context.Context, cellID string) (CellDeploymentStatus, error) {
	if err := s.refuseReserveCell(ctx, cellID, s.database); err != nil {
		return CellDeploymentStatus{}, err
	}
	base, err := s.cellDeploymentBaseStatus(ctx, cellID)
	if err != nil {
		return CellDeploymentStatus{}, err
	}
	counts, err := s.cellPerHostCounts(ctx, cellID)
	if err != nil {
		return CellDeploymentStatus{}, err
	}
	return CellDeploymentStatus{CellDeploymentBaseStatus: base, CellPerHostCounts: counts}, nil
}

// ReserveAwareCellDeploymentStatus returns the reserve-aware status.
func (s *RelayAssignmentStore) ReserveAwareCellDeploymentStatus(ctx context.Context, cellID string) (ReserveAwareCellDeploymentStatus, error) {
	reserveCells, err := s.ReserveModeCells(ctx, s.database)
	if err != nil {
		return ReserveAwareCellDeploymentStatus{}, err
	}
	base, err := s.cellDeploymentBaseStatus(ctx, cellID)
	if err != nil {
		return ReserveAwareCellDeploymentStatus{}, err
	}
	if reserveCells == nil {
		return ReserveAwareCellDeploymentStatus{}, &RelayCellInReserveModeError{}
	}
	if reserveCells[cellID] {
		return ReserveAwareCellDeploymentStatus{AdmitMode: "reserve", Status: CellDeploymentStatus{CellDeploymentBaseStatus: base}}, nil
	}
	counts, err := s.cellPerHostCounts(ctx, cellID)
	if err != nil {
		return ReserveAwareCellDeploymentStatus{}, err
	}
	return ReserveAwareCellDeploymentStatus{AdmitMode: "db", Status: CellDeploymentStatus{CellDeploymentBaseStatus: base, CellPerHostCounts: counts}}, nil
}

func (s *RelayAssignmentStore) cellDeploymentBaseStatus(ctx context.Context, cellID string) (CellDeploymentBaseStatus, error) {
	rows, err := s.database.Query(ctx,
		`SELECT cell.*, runtime.cell_url AS runtime_cell_url,
           admission.admission_state,
           runtime.cell_incarnation AS runtime_cell_incarnation,
           runtime.started_at AS runtime_started_at, runtime.ready AS runtime_ready,
           runtime.observed_requests AS runtime_observed_requests,
           runtime.last_heartbeat_at AS runtime_last_heartbeat_at,
           COALESCE(capabilities.regional_rehome_protocol, 0)
             AS runtime_regional_rehome_protocol
         FROM relay_cells cell
         LEFT JOIN relay_cell_admission admission ON admission.cell_id = cell.cell_id
         LEFT JOIN relay_cell_runtime runtime ON runtime.cell_id = cell.cell_id
         LEFT JOIN relay_cell_capabilities capabilities
           ON capabilities.cell_id = runtime.cell_id
          AND capabilities.cell_incarnation = runtime.cell_incarnation
         WHERE cell.cell_id = ?`, []any{cellID})
	if err != nil {
		return CellDeploymentBaseStatus{}, err
	}
	if len(rows) == 0 {
		return CellDeploymentBaseStatus{}, errors.New("cell_not_found")
	}
	cellRow := rows[0]
	connectionRows, err := s.database.Query(ctx,
		`SELECT `+ConnectionCapColumnsSQL+`,
           connection_runtime.total_connections, connection_runtime.in_flight_connections,
           connection_runtime.reserved_connection_units,
           connection_runtime.enforced_connection_units,
           connection_runtime.last_heartbeat_at,
           current_runtime.cell_incarnation AS current_incarnation,
           connection_runtime.cell_incarnation AS connection_incarnation,
           (SELECT COUNT(*) FROM relay_control_connection_reservations reservation
            WHERE reservation.cell_id = limits.cell_id
              AND reservation.state IN
                ('reserved', 'late-arrival-debt', 'claimed')) AS outstanding_reservations
         FROM relay_cell_connection_limits limits
         LEFT JOIN relay_cell_connection_runtime connection_runtime
           ON connection_runtime.cell_id = limits.cell_id
         LEFT JOIN relay_cell_runtime current_runtime
           ON current_runtime.cell_id = limits.cell_id
         WHERE limits.cell_id = ?`, []any{cellID})
	if err != nil {
		return CellDeploymentBaseStatus{}, err
	}
	var connectionRow *database.SqlRow
	if len(connectionRows) > 0 {
		connectionRow = &connectionRows[0]
	}
	runtimeHeartbeat := optionalSQLInt(cellRow, "runtime_last_heartbeat_at")
	region, err := s.cellRegion(ctx, s.database, cellID)
	if err != nil {
		return CellDeploymentBaseStatus{}, err
	}
	admissionState, err := parseCellAdmissionState(sqlText(cellRow, "admission_state"))
	if err != nil {
		return CellDeploymentBaseStatus{}, err
	}
	status := CellDeploymentBaseStatus{
		CellID:           cellID,
		CellURL:          sqlText(cellRow, "cell_url"),
		Region:           region,
		Enabled:          sqlInt(cellRow, "enabled") == 1,
		AdmissionState:   admissionState,
		CapacityRequests: sqlInt(cellRow, "capacity_requests"),
	}
	if connectionRow != nil {
		connectionHeartbeat := optionalSQLInt(*connectionRow, "last_heartbeat_at")
		capacity := readCellConnectionCap(*connectionRow)
		status.ConnectionCapacity = &CellConnectionCapacityStatus{
			CellConnectionCap:          capacity,
			ObservedConnections:        derefInt(optionalSQLInt(*connectionRow, "total_connections"), 0),
			InFlightConnections:        derefInt(optionalSQLInt(*connectionRow, "in_flight_connections"), 0),
			ReservedConnectionUnits:    derefInt(optionalSQLInt(*connectionRow, "reserved_connection_units"), 0),
			EnforcedConnectionUnits:    derefInt(optionalSQLInt(*connectionRow, "enforced_connection_units"), 0),
			PendingControlReservations: sqlInt(*connectionRow, "outstanding_reservations"),
			HeartbeatFresh: connectionHeartbeat != nil && *connectionHeartbeat > s.now()-s.heartbeatTTLMs &&
				sameOptionalString(optionalSQLText(*connectionRow, "current_incarnation"), optionalSQLText(*connectionRow, "connection_incarnation")),
		}
	}
	if runtimeHeartbeat != nil {
		status.Runtime = &CellRuntimeStatus{
			CellURL:                sqlText(cellRow, "runtime_cell_url"),
			CellIncarnation:        sqlText(cellRow, "runtime_cell_incarnation"),
			StartedAt:              sqlInt(cellRow, "runtime_started_at"),
			Ready:                  sqlInt(cellRow, "runtime_ready") == 1,
			ObservedRequests:       sqlInt(cellRow, "runtime_observed_requests"),
			LastHeartbeatAt:        *runtimeHeartbeat,
			HeartbeatFresh:         *runtimeHeartbeat > s.now()-s.heartbeatTTLMs,
			RegionalRehomeProtocol: sqlInt(cellRow, "runtime_regional_rehome_protocol"),
		}
	}
	return status, nil
}

func (s *RelayAssignmentStore) cellPerHostCounts(ctx context.Context, cellID string) (CellPerHostCounts, error) {
	activityRows, err := s.database.Query(ctx,
		`WITH activity AS (
           SELECT COUNT(*) AS activity_lease_count,
             COALESCE(SUM(request_units), 0) AS activity_request_units,
             COALESCE(SUM(CASE WHEN activity_kind = 'control'
                                    AND activity_id LIKE 'control-pending:%'
                                    AND request_units = 1
                               THEN 1 ELSE 0 END), 0) AS pending_control_units
           FROM relay_assignment_activity_leases WHERE cell_id = ?
         )
         SELECT cell.reserved_requests,
           activity.activity_lease_count, activity.activity_request_units,
           activity.activity_lease_count - activity.pending_control_units
             AS restart_blocking_activity_leases,
           activity.activity_request_units - activity.pending_control_units
             AS restart_blocking_activity_request_units,
           cell.reserved_requests - activity.pending_control_units
             AS restart_blocking_reserved_requests
         FROM relay_cells cell
         CROSS JOIN activity
         WHERE cell.cell_id = ?`, []any{cellID, cellID})
	if err != nil {
		return CellPerHostCounts{}, err
	}
	if len(activityRows) == 0 {
		return CellPerHostCounts{}, errors.New("cell_not_found")
	}
	activityRow := activityRows[0]
	assignmentRows, err := s.database.Query(ctx,
		`SELECT COUNT(*) AS assignment_count FROM relay_assignments WHERE cell_id = ?`, []any{cellID})
	if err != nil {
		return CellPerHostCounts{}, err
	}
	migrationRows, err := s.database.Query(ctx,
		`SELECT
           COALESCE(SUM(CASE WHEN source_cell_id = ? THEN 1 ELSE 0 END), 0)
             AS outgoing_migrations,
           COALESCE(SUM(CASE WHEN target_cell_id = ? THEN 1 ELSE 0 END), 0)
             AS incoming_migrations
         FROM relay_assignment_migrations
         WHERE completed_at IS NULL AND aborted_at IS NULL
           AND (source_cell_id = ? OR target_cell_id = ?)`,
		[]any{cellID, cellID, cellID, cellID})
	if err != nil {
		return CellPerHostCounts{}, err
	}
	assignmentCount := int64(0)
	if len(assignmentRows) > 0 {
		assignmentCount = sqlInt(assignmentRows[0], "assignment_count")
	}
	migrationRow := database.SqlRow{}
	if len(migrationRows) > 0 {
		migrationRow = migrationRows[0]
	}
	return CellPerHostCounts{
		ReservedRequests:                    sqlInt(activityRow, "reserved_requests"),
		Assignments:                         assignmentCount,
		ActivityLeases:                      sqlInt(activityRow, "activity_lease_count"),
		ActivityRequestUnits:                sqlInt(activityRow, "activity_request_units"),
		RestartBlockingActivityLeases:       sqlInt(activityRow, "restart_blocking_activity_leases"),
		RestartBlockingActivityRequestUnits: sqlInt(activityRow, "restart_blocking_activity_request_units"),
		RestartBlockingReservedRequests:     sqlInt(activityRow, "restart_blocking_reserved_requests"),
		OutgoingMigrations:                  sqlInt(migrationRow, "outgoing_migrations"),
		IncomingMigrations:                  sqlInt(migrationRow, "incoming_migrations"),
	}, nil
}

var _ = sort.Strings
