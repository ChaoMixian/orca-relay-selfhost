package assignment

// Port of RelayAssignmentStore constructor and the cell-admission/configuration
// half of assignment-store.ts.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

type reserveModeReadState struct {
	cells          map[string]bool
	admitsDatabase map[string]bool
	readAt         float64
}

type reserveModeFlight struct {
	done chan struct{}
}

// RelayAssignmentStore is the durable assignment store.
type RelayAssignmentStore struct {
	database database.RelayDatabase
	now      func() int64

	regionalRehomeCohortPercent  int64
	regionalRehomeDirectorRegion *relaycontract.RelayRegion
	requireLiveCells             bool
	heartbeatTTLMs               int64
	recordControlRenewal         func(durationMs float64, outcome ControlRenewalOutcome)
	deadCellVerdict              func(cellID string, now int64) *DeadCellVerdict

	reserveModeMutex           sync.Mutex
	reserveModeRead            *reserveModeReadState
	reserveModeFailureLoggedAt float64
	reserveModeFailedAt        float64
	reserveModeInFlight        *reserveModeFlight
	reserveModeGeneration      int64

	placementLoadBand         *PlacementLoadBand
	admissionSelector         *RelayCellAdmissionSelector
	migrationCellRegistrar    *RelayMigrationCellRegistrar
	activityQueue             *AssignmentIdentityQueue
	releasedReservationReaper *HeapWindowReaper

	assignmentMutex sync.Mutex

	quarantineMutex                   sync.Mutex
	regionalRehomeCandidateQuarantine map[string]regionalRehomeQuarantineEntry

	regionalMutex                   sync.Mutex
	idleRegionalCandidateCursor     *IdleRehomeHostCursor
	regionalRehomeSQLFailuresBreach *RegionalRehomeSQLFailuresBreach
	regionalRehomePollTelemetry     *RegionalRehomePollTelemetry
}

type regionalRehomeQuarantineEntry struct {
	failures int64
	until    int64
}

// NewRelayAssignmentStore constructs the store.
func NewRelayAssignmentStore(db database.RelayDatabase, now func() int64, options RelayAssignmentStoreOptions) *RelayAssignmentStore {
	if now == nil {
		now = nowMillis
	}
	cohort := int64(0)
	if options.RegionalRehomeCohortPercent != nil {
		cohort = *options.RegionalRehomeCohortPercent
	}
	if cohort < 0 || cohort > 100 {
		panic("invalid_regional_rehome_cohort")
	}
	heartbeatTTL := int64(45_000)
	if options.HeartbeatTTLMs != nil {
		heartbeatTTL = *options.HeartbeatTTLMs
	}
	requireLive := false
	if options.RequireLiveCells != nil {
		requireLive = *options.RequireLiveCells
	}
	store := &RelayAssignmentStore{
		database:                          db,
		now:                               now,
		regionalRehomeCohortPercent:       cohort,
		regionalRehomeDirectorRegion:      options.RegionalRehomeDirectorRegion,
		requireLiveCells:                  requireLive,
		heartbeatTTLMs:                    heartbeatTTL,
		recordControlRenewal:              options.RecordControlRenewal,
		deadCellVerdict:                   options.DeadCellVerdict,
		placementLoadBand:                 options.PlacementLoadBand,
		reserveModeFailedAt:               negInf(),
		reserveModeFailureLoggedAt:        negInf(),
		activityQueue:                     NewAssignmentIdentityQueue(),
		regionalRehomeCandidateQuarantine: make(map[string]regionalRehomeQuarantineEntry),
	}
	store.admissionSelector = NewRelayCellAdmissionSelector(db, now)
	store.migrationCellRegistrar = NewRelayMigrationCellRegistrar(db, now)
	store.releasedReservationReaper = NewHeapWindowReaper(
		"relay_control_connection_reservations",
		`state = 'released' AND released_at <= ?`,
		HeapWindowReapBudget{PagesPerStatement: 16, MaxPagesPerTick: 128, MaxRowsPerTick: 400, BudgetMs: 250})
	store.regionalRehomePollTelemetry = NewRegionalRehomePollTelemetry(nil)
	return store
}

// Database exposes the store's database (for tests and callers that share it).
func (s *RelayAssignmentStore) Database() database.RelayDatabase { return s.database }

// Now reports the store clock.
func (s *RelayAssignmentStore) Now() int64 { return s.now() }

// ReserveModeCells reads the reserve-mode cell set, with the TS cache/stale
// semantics.
func (s *RelayAssignmentStore) ReserveModeCells(ctx context.Context, db database.RelayDatabase) (map[string]bool, error) {
	at := performanceNow()
	s.reserveModeMutex.Lock()
	cached := s.reserveModeRead
	if db == nil {
		db = s.database
	}
	answer := func() map[string]bool {
		read := s.reserveModeRead
		if read != nil && performanceNow()-read.readAt <= reserveModeStaleMS {
			return copyBoolSet(read.cells)
		}
		return nil
	}
	if db != s.database ||
		(cached != nil && at-cached.readAt < reserveModeCacheMS) ||
		at-s.reserveModeFailedAt < reserveModeFailureBackoffMS {
		result := answer()
		s.reserveModeMutex.Unlock()
		return result, nil
	}
	if s.reserveModeInFlight == nil {
		flight := &reserveModeFlight{done: make(chan struct{})}
		s.reserveModeInFlight = flight
		generation := s.reserveModeGeneration
		s.reserveModeMutex.Unlock()
		s.readReserveModes(ctx, db, at, generation)
		s.reserveModeMutex.Lock()
		if s.reserveModeInFlight == flight {
			s.reserveModeInFlight = nil
		}
		close(flight.done)
		result := answer()
		s.reserveModeMutex.Unlock()
		return result, nil
	}
	flight := s.reserveModeInFlight
	s.reserveModeMutex.Unlock()
	select {
	case <-flight.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	s.reserveModeMutex.Lock()
	result := answer()
	s.reserveModeMutex.Unlock()
	return result, nil
}

func (s *RelayAssignmentStore) readReserveModes(ctx context.Context, db database.RelayDatabase, at float64, generation int64) {
	rows, err := db.Query(ctx,
		`SELECT m.cell_id, e.cell_id AS admits_database
         FROM relay_cell_admit_modes m
         LEFT JOIN relay_cell_admit_effective e
           ON e.cell_id = m.cell_id
          AND e.mode = 'db'
          AND e.updated_at > ?
          AND e.cell_incarnation =
            (SELECT r.cell_incarnation FROM relay_cell_runtime r WHERE r.cell_id = m.cell_id)
         WHERE m.admit_mode <> 'db'`,
		[]any{s.now() - cellAdmitEffectiveFreshMS})
	s.reserveModeMutex.Lock()
	defer s.reserveModeMutex.Unlock()
	if generation != s.reserveModeGeneration {
		return
	}
	if err != nil {
		s.reserveModeFailedAt = performanceNow()
		if at-s.reserveModeFailureLoggedAt >= reserveModeFailureLogMS {
			s.reserveModeFailureLoggedAt = at
			var lastReadAge any
			if s.reserveModeRead != nil {
				lastReadAge = int64(at - s.reserveModeRead.readAt)
			}
			warnJSON(map[string]any{
				"event":         "orca_relay_reserve_mode_read_failed",
				"reason":        err.Error(),
				"lastReadAgeMs": lastReadAge,
			})
		}
		return
	}
	cells := make(map[string]bool, len(rows))
	admits := make(map[string]bool)
	for _, row := range rows {
		cellID := sqlText(row, "cell_id")
		cells[cellID] = true
		if value, present := row["admits_database"]; present && value != nil {
			admits[cellID] = true
		}
	}
	s.reserveModeRead = &reserveModeReadState{cells: cells, admitsDatabase: admits, readAt: at}
}

func copyBoolSet(source map[string]bool) map[string]bool {
	if source == nil {
		return nil
	}
	result := make(map[string]bool, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

func (s *RelayAssignmentStore) reserveCellAdmitsDatabase(cellID string) bool {
	s.reserveModeMutex.Lock()
	defer s.reserveModeMutex.Unlock()
	read := s.reserveModeRead
	return read != nil && performanceNow()-read.readAt <= 2*reserveModeCacheMS && read.admitsDatabase[cellID]
}

func (s *RelayAssignmentStore) mayBeReserveCell(ctx context.Context, cellID string, db database.RelayDatabase) (bool, error) {
	cells, err := s.ReserveModeCells(ctx, db)
	if err != nil {
		return false, err
	}
	if cells == nil {
		s.reserveModeMutex.Lock()
		if s.reserveModeRead != nil {
			cells = s.reserveModeRead.cells
		}
		s.reserveModeMutex.Unlock()
	}
	if cells == nil {
		return true, nil
	}
	return cells[cellID], nil
}

func (s *RelayAssignmentStore) refuseReserveCell(ctx context.Context, cellID string, db database.RelayDatabase) error {
	cells, err := s.ReserveModeCells(ctx, db)
	if err != nil {
		return err
	}
	if cells == nil {
		return &RelayCellInReserveModeError{}
	}
	if cells[cellID] {
		return &RelayCellInReserveModeError{CellID: &cellID}
	}
	return nil
}

func (s *RelayAssignmentStore) liveReserveCell(ctx context.Context, cellID string, db database.RelayDatabase, now int64) (bool, error) {
	maybe, err := s.mayBeReserveCell(ctx, cellID, db)
	if err != nil {
		return false, err
	}
	if !maybe {
		return false, nil
	}
	if !s.requireLiveCells {
		return true, nil
	}
	return s.heartbeatFresh(ctx, db, cellID, now)
}

func (s *RelayAssignmentStore) heartbeatFresh(ctx context.Context, db database.RelayDatabase, cellID string, now int64) (bool, error) {
	rows, err := db.Query(ctx,
		`SELECT cell_id FROM relay_cell_runtime WHERE cell_id = ? AND last_heartbeat_at > ?`,
		[]any{cellID, now - s.heartbeatTTLMs})
	if err != nil {
		return false, err
	}
	return len(rows) == 1, nil
}

// RecordCellAdmitEffective records the cell's effective admit mode.
func (s *RelayAssignmentStore) RecordCellAdmitEffective(ctx context.Context, cellID, cellIncarnation, mode string) error {
	_, err := s.database.Query(ctx,
		`INSERT INTO relay_cell_admit_effective (cell_id, cell_incarnation, mode, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT (cell_id) DO UPDATE SET
         cell_incarnation = excluded.cell_incarnation,
         mode = excluded.mode,
         updated_at = excluded.updated_at`,
		[]any{cellID, cellIncarnation, mode, s.now()})
	return err
}

// ClaimDeadManTripSlot claims a dead-man trip slot.
func (s *RelayAssignmentStore) ClaimDeadManTripSlot(ctx context.Context, input DeadManTripInput) (bool, error) {
	input.Now = s.now()
	return ClaimDeadManTripSlot(ctx, s.database, input)
}

// CellHeartbeatFresh reports a fresh heartbeat.
func (s *RelayAssignmentStore) CellHeartbeatFresh(ctx context.Context, cellID string) (bool, error) {
	return s.heartbeatFresh(ctx, s.database, cellID, s.now())
}

// CellAdmitMode reads a cell's raw admit mode.
func (s *RelayAssignmentStore) CellAdmitMode(ctx context.Context, cellID string) (string, *int64, error) {
	rows, err := s.database.Query(ctx,
		`SELECT admit_mode, updated_at FROM relay_cell_admit_modes WHERE cell_id = ?`, []any{cellID})
	if err != nil {
		return "", nil, err
	}
	if len(rows) == 0 {
		return "db", nil, nil
	}
	mode := "db"
	if sqlText(rows[0], "admit_mode") == "reserve" {
		mode = "reserve"
	}
	return mode, optionalSQLInt(rows[0], "updated_at"), nil
}

// SetCellAdmitMode writes a cell's admit mode.
func (s *RelayAssignmentStore) SetCellAdmitMode(ctx context.Context, cellID, admitMode string) error {
	now := s.now()
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if admitMode == "reserve" {
			openFlows := []struct {
				kind   string
				sql    string
				params []any
			}{
				{"migration", `SELECT user_id FROM relay_assignment_migrations
             WHERE (source_cell_id = ? OR target_cell_id = ?)
               AND completed_at IS NULL AND aborted_at IS NULL LIMIT 1`, []any{cellID, cellID}},
				{"rehome", `SELECT attempt_id FROM relay_region_rehome_attempts
             WHERE (source_cell_id = ? OR target_cell_id = ?)
               AND completed_at IS NULL AND aborted_at IS NULL LIMIT 1`, []any{cellID, cellID}},
				{"drain", `SELECT attempt_id FROM relay_cell_drain_attempt_states
             WHERE cell_id = ? AND state <> 'proven-not-delivered'
               AND cell_incarnation = (SELECT cell_incarnation FROM relay_cell_runtime WHERE cell_id = ?)
             LIMIT 1`, []any{cellID, cellID}},
			}
			for _, flow := range openFlows {
				rows, err := transaction.QueryLocked(ctx, flow.sql, flow.params, database.RelayLockOptions{})
				if err != nil {
					return err
				}
				if len(rows) > 0 {
					return fmt.Errorf("cell_has_open_%s", flow.kind)
				}
			}
		}
		_, err := transaction.Query(ctx,
			`INSERT INTO relay_cell_admit_modes (cell_id, admit_mode, updated_at) VALUES (?, ?, ?)
         ON CONFLICT (cell_id) DO UPDATE SET admit_mode = excluded.admit_mode, updated_at = excluded.updated_at`,
			[]any{cellID, admitMode, now})
		return err
	}, nil)
	if err != nil {
		return err
	}
	s.reserveModeMutex.Lock()
	s.reserveModeRead = nil
	s.reserveModeFailedAt = negInf()
	s.reserveModeGeneration++
	s.reserveModeInFlight = nil
	s.reserveModeMutex.Unlock()
	return nil
}

func negInf() float64 { return -1e308 }

// ReconcileCells reconciles configured cells.
func (s *RelayAssignmentStore) ReconcileCells(ctx context.Context, cells []RelayCellConfig, disableMissing bool) error {
	return s.reconcileCellsWithOptions(ctx, cells, disableMissing, nil)
}

// ReconcileCellsAtStartup reconciles without disabling missing cells.
func (s *RelayAssignmentStore) ReconcileCellsAtStartup(ctx context.Context, cells []RelayCellConfig) error {
	return s.reconcileCellsWithOptions(ctx, cells, false, &database.RelayTransactionOptions{ReportRetries: new(false)})
}

func (s *RelayAssignmentStore) reconcileCellsWithOptions(ctx context.Context, cells []RelayCellConfig, disableMissing bool, transactionOptions *database.RelayTransactionOptions) error {
	now := s.now()
	sorted := append([]RelayCellConfig{}, cells...)
	sort.Slice(sorted, func(left, right int) bool { return sorted[left].ID < sorted[right].ID })
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if _, err := transaction.QueryLocked(ctx, `SELECT cell_id FROM relay_cells ORDER BY cell_id ASC`, nil, database.RelayLockOptions{}); err != nil {
			return err
		}
		for _, cell := range sorted {
			enabled := int64(1)
			if cell.InitiallyEnabled != nil && !*cell.InitiallyEnabled {
				enabled = 0
			}
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_cells
           (cell_id, cell_url, enabled, capacity_requests, reserved_requests,
            observed_requests, last_heartbeat_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT (cell_id) DO UPDATE SET
             capacity_requests = excluded.capacity_requests,
             last_heartbeat_at = excluded.last_heartbeat_at,
             updated_at = excluded.updated_at`,
				[]any{cell.ID, cell.URL, enabled, cell.CapacityRequests, 0, 0, now, now}); err != nil {
				return err
			}
			region := relaycontract.RELAY_DEFAULT_REGION
			if cell.Region != nil {
				region = *cell.Region
			}
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_cell_regions (cell_id, region) VALUES (?, ?)
           ON CONFLICT (cell_id) DO UPDATE SET region = excluded.region`, []any{cell.ID, string(region)}); err != nil {
				return err
			}
			if err := ensureCellAdmission(ctx, transaction, cell.ID, stateFromEnabled(!(cell.InitiallyEnabled != nil && !*cell.InitiallyEnabled)), now); err != nil {
				return err
			}
			if err := writeCellConnectionLimit(ctx, transaction, cell, now); err != nil {
				return err
			}
		}
		current, err := transaction.Query(ctx, `SELECT cell_id, enabled FROM relay_cells ORDER BY cell_id ASC`, nil)
		if err != nil {
			return err
		}
		for _, row := range current {
			if err := ensureCellAdmission(ctx, transaction, sqlText(row, "cell_id"), stateFromEnabled(sqlInt(row, "enabled") == 1), now); err != nil {
				return err
			}
		}
		if disableMissing {
			ids := make(map[string]bool, len(sorted))
			for _, cell := range sorted {
				ids[cell.ID] = true
			}
			for _, row := range current {
				cellID := sqlText(row, "cell_id")
				if ids[cellID] {
					continue
				}
				state, err := cellAdmissionState(ctx, transaction, cellID)
				if err != nil {
					return err
				}
				if state != CellAdmissionExistingOnly {
					if err := setCellAdmissionBeforeBoundary(ctx, transaction, cellID, CellAdmissionExistingOnly, now); err != nil {
						return err
					}
				}
			}
		}
		return synchronizeCellAdmissionBoundary(ctx, transaction, now)
	}, transactionOptions)
}

// ConfigureCell writes one cell configuration.
func (s *RelayAssignmentStore) ConfigureCell(ctx context.Context, cell RelayCellConfig, admission any) error {
	now := s.now()
	state := CellAdmissionGeneral
	switch typed := admission.(type) {
	case bool:
		state = stateFromEnabled(typed)
	case CellAdmissionState:
		state = typed
	case string:
		parsed, err := parseCellAdmissionState(typed)
		if err != nil {
			return err
		}
		state = parsed
	default:
		return errors.New("invalid_cell_admission_state")
	}
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		cells, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cells ORDER BY cell_id ASC`, nil, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		var current *database.SqlRow
		for index := range cells {
			if sqlText(cells[index], "cell_id") == cell.ID {
				current = &cells[index]
				break
			}
		}
		if current != nil && sqlInt(*current, "reserved_requests") > cell.CapacityRequests {
			return errors.New("cell_capacity_below_reserved")
		}
		enabled := int64(1)
		if state == CellAdmissionExistingOnly {
			enabled = 0
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_cells
         (cell_id, cell_url, enabled, capacity_requests, reserved_requests,
          observed_requests, last_heartbeat_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (cell_id) DO UPDATE SET
           cell_url = excluded.cell_url,
           enabled = excluded.enabled,
           capacity_requests = excluded.capacity_requests,
           updated_at = excluded.updated_at`,
			[]any{cell.ID, cell.URL, enabled, cell.CapacityRequests, 0, 0, now, now}); err != nil {
			return err
		}
		region := relaycontract.RELAY_DEFAULT_REGION
		if cell.Region != nil {
			region = *cell.Region
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_cell_regions (cell_id, region) VALUES (?, ?)
         ON CONFLICT (cell_id) DO UPDATE SET region = excluded.region`, []any{cell.ID, string(region)}); err != nil {
			return err
		}
		if err := ensureCellAdmission(ctx, transaction, cell.ID, state, now); err != nil {
			return err
		}
		if err := setCellAdmissionBeforeBoundary(ctx, transaction, cell.ID, state, now); err != nil {
			return err
		}
		return writeCellConnectionLimit(ctx, transaction, cell, now)
	}, nil)
}

// SetCellEnabled sets enabled via admission state.
func (s *RelayAssignmentStore) SetCellEnabled(ctx context.Context, cellID string, enabled bool) error {
	return s.SetCellAdmissionState(ctx, cellID, stateFromEnabled(enabled))
}

// SetCellAdmissionState writes admission before the selector boundary.
func (s *RelayAssignmentStore) SetCellAdmissionState(ctx context.Context, cellID string, state CellAdmissionState) error {
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		return setCellAdmissionBeforeBoundary(ctx, transaction, cellID, state, s.now())
	}, nil)
}

// ApplyCellAdmissionSelector applies a selector membership.
func (s *RelayAssignmentStore) ApplyCellAdmissionSelector(ctx context.Context, input CellAdmissionApplyInput) (bool, CellAdmissionSelector, error) {
	result, err := s.admissionSelector.Apply(ctx, input)
	return result.Changed, result.Selector, err
}

// InspectCellAdmissionSelector inspects a selector.
func (s *RelayAssignmentStore) InspectCellAdmissionSelector(ctx context.Context, attemptID *string) (CellAdmissionSelectorInspection, error) {
	return s.admissionSelector.Inspect(ctx, attemptID)
}

// AddMigrationCells registers migration cells.
func (s *RelayAssignmentStore) AddMigrationCells(ctx context.Context, input AddMigrationCellsInput) (bool, CellAdmissionSelector, error) {
	result, err := s.migrationCellRegistrar.Add(ctx, input)
	return result.Changed, result.Selector, err
}

// marshalFields is a tiny helper for event lines that must stay generic.
func marshalFields(fields map[string]any) string {
	encoded, _ := json.Marshal(fields)
	return string(encoded)
}
