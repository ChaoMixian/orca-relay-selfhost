// Port of cloud/apps/relay/src/edge-relay.ts: the director's edge assignment
// override. With `admin` (the edge keeps host data in its objects) every move
// onto the edge pushes the host's devices before the answer, and every move
// off exports them back first.

package edge

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// EDGE_CELL_ID: hosts the director has moved to the relay edge carry this cell
// id on their assignment row. The relay_cells row exists only so cells resolve
// the row (a phone of a moved host gets WRONG_CELL, never HOST_OFFLINE) and so
// the admission selector carries it as existing-only. It is never enabled, has
// no capacity, no runtime row, no fence and is never a reserve cell.
const EDGE_CELL_ID = "edge"

// EdgeAssignments is the edge assignment override.
type EdgeAssignments struct {
	database database.RelayDatabase
	// Config is the edge config.
	Config EdgeRelayConfig
	now    func() int64
	admin  EdgeAdmin

	mutex               sync.Mutex
	seeded              bool
	exportFailingSince  *int64
	exportLastFailureAt *int64
	// Edge admin calls in flight under an assignment row lock (pushes), capped
	// at EDGE_LOCKED_CALLS_MAX.
	lockedCalls int64
}

// NewEdgeAssignments mirrors the EdgeAssignments constructor.
func NewEdgeAssignments(db database.RelayDatabase, config EdgeRelayConfig, now func() int64, admin EdgeAdmin) *EdgeAssignments {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &EdgeAssignments{database: db, Config: config, now: now, admin: admin}
}

// Pushes reports whether the edge keeps host data in its objects.
func (e *EdgeAssignments) Pushes() bool {
	return e.admin != nil
}

// Ready reports whether the edge row is registered. The override answers
// nothing until then; before that a moved host's phones would find no cell row
// and be told HOST_OFFLINE forever.
func (e *EdgeAssignments) Ready() bool {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	return e.seeded
}

// EnsureEdgeCell mirrors ensureEdgeCell.
func (e *EdgeAssignments) EnsureEdgeCell(ctx context.Context) error {
	now := e.now()
	err := e.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if _, err := transaction.QueryLocked(ctx, `SELECT cell_id FROM relay_cells ORDER BY cell_id ASC`, nil, database.RelayLockOptions{}); err != nil {
			return err
		}
		// Row locks do not stop another director inserting the same new key;
		// the selector row lock serializes concurrent seeds, and the insert
		// below tolerates a lost race anyway.
		selector, err := assignment.LockedSelector(ctx, transaction)
		if err != nil {
			return err
		}
		existing, err := transaction.Query(ctx, `SELECT cell_url FROM relay_cells WHERE cell_id = ?`, []any{EDGE_CELL_ID})
		if err != nil {
			return err
		}
		if len(existing) == 0 {
			// Refuse to add to a selector that already drifted; the roll that
			// owns it must settle first.
			if err := assignment.RequireSelectorMatchesAdmission(ctx, transaction, selector); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_cells
           (cell_id, cell_url, enabled, capacity_requests, reserved_requests,
            observed_requests, last_heartbeat_at, updated_at)
           VALUES (?, ?, 0, 0, 0, 0, ?, ?)
           ON CONFLICT (cell_id) DO NOTHING`,
				[]any{EDGE_CELL_ID, e.Config.CellURL, now, now}); err != nil {
				return err
			}
		} else {
			cellURL, err := text(existing[0], "cell_url")
			if err != nil {
				return err
			}
			if cellURL != e.Config.CellURL {
				if _, err := transaction.Query(ctx,
					`UPDATE relay_cells SET cell_url = ?, updated_at = ? WHERE cell_id = ?`,
					[]any{e.Config.CellURL, now, EDGE_CELL_ID}); err != nil {
					return err
				}
			}
		}
		return assignment.RegisterExistingOnlyCell(ctx, transaction, EDGE_CELL_ID, now)
	}, nil)
	if err != nil {
		return err
	}
	e.mutex.Lock()
	e.seeded = true
	e.mutex.Unlock()
	return nil
}

// EdgeAssignment mirrors edgeAssignment: answer a host that is on the edge
// without moving anything. The director's liveness rule would otherwise read
// the edge row as "no answer" and re-place the host on a cell it is not
// connected to.
func (e *EdgeAssignments) EdgeAssignment(ctx context.Context, identity Identity) (*RelayAssignment, error) {
	if !e.Ready() {
		return nil, nil
	}
	rows, err := e.database.Query(ctx,
		`SELECT cell_id, assignment_epoch, lease_expires_at FROM relay_assignments
         WHERE user_id = ? AND relay_host_id = ?`,
		[]any{identity.UserID, identity.RelayHostID})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	row := rows[0]
	cellID, err := text(row, "cell_id")
	if err != nil {
		return nil, err
	}
	if cellID != EDGE_CELL_ID {
		return nil, nil
	}
	epoch, err := integer(row, "assignment_epoch")
	if err != nil {
		return nil, err
	}
	leaseExpiresAt, err := integer(row, "lease_expires_at")
	if err != nil {
		return nil, err
	}
	return e.answer(identity, epoch, leaseExpiresAt), nil
}

// MoveToEdge mirrors moveToEdge: the host's own ask, moving its row to the
// edge and minting a strictly newer epoch only when the cell changes.
func (e *EdgeAssignments) MoveToEdge(ctx context.Context, identity Identity, mapFloor int64, region *relaycontract.RelayRegion) (*RelayAssignment, error) {
	now := e.now()
	leaseExpiresAt := now + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs
	var answer *RelayAssignment
	err := e.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		rows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?`,
			[]any{identity.UserID, identity.RelayHostID},
			database.RelayLockOptions{FailIfUnavailable: true})
		if err != nil {
			if err.Error() == "database_lock_unavailable" {
				return &EdgeMoveBusyError{}
			}
			return err
		}
		if len(rows) == 0 {
			epoch := mapFloor + 1
			// A missing row locks nothing: a concurrent first ask may insert it
			// first. The loser answers the winner's row, so both asks return
			// one epoch.
			inserted, err := transaction.Query(ctx,
				`INSERT INTO relay_assignments
           (user_id, relay_host_id, cell_id, assignment_epoch, lease_expires_at, last_activity_at,
            reserved_controls, reserved_splices, reserved_invites, pending_installs,
            pending_confirmations, migration_leases)
           VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0)
           ON CONFLICT (user_id, relay_host_id) DO NOTHING
           RETURNING assignment_epoch`,
				[]any{identity.UserID, identity.RelayHostID, EDGE_CELL_ID, epoch, leaseExpiresAt, now})
			if err != nil {
				return err
			}
			if len(inserted) == 1 {
				pushed, err := e.pushOnto(ctx, transaction, identity, epoch, region)
				if err != nil {
					return err
				}
				answer = e.answer(identity, pushed, leaseExpiresAt)
				return nil
			}
			winnerRows, err := transaction.Query(ctx,
				`SELECT cell_id, assignment_epoch, lease_expires_at FROM relay_assignments
             WHERE user_id = ? AND relay_host_id = ?`,
				[]any{identity.UserID, identity.RelayHostID})
			if err != nil {
				return err
			}
			if len(winnerRows) == 0 {
				return &EdgeMoveBusyError{}
			}
			winner := winnerRows[0]
			winnerCell, err := text(winner, "cell_id")
			if err != nil {
				return err
			}
			if winnerCell != EDGE_CELL_ID {
				return &EdgeMoveBusyError{}
			}
			winnerEpoch, err := integer(winner, "assignment_epoch")
			if err != nil {
				return err
			}
			winnerLease, err := integer(winner, "lease_expires_at")
			if err != nil {
				return err
			}
			answer = e.answer(identity, winnerEpoch, winnerLease)
			return nil
		}
		row := rows[0]
		cellID, err := text(row, "cell_id")
		if err != nil {
			return err
		}
		if cellID == EDGE_CELL_ID {
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignments SET lease_expires_at = ?, last_activity_at = ?
           WHERE user_id = ? AND relay_host_id = ?`,
				[]any{leaseExpiresAt, now, identity.UserID, identity.RelayHostID}); err != nil {
				return err
			}
			epoch, err := integer(row, "assignment_epoch")
			if err != nil {
				return err
			}
			answer = e.answer(identity, epoch, leaseExpiresAt)
			return nil
		}
		units, err := requestUnits(row)
		if err != nil {
			return err
		}
		if units > 0 {
			return &EdgeMoveDeferredError{Reason: "units_held"}
		}
		rowEpoch, err := integer(row, "assignment_epoch")
		if err != nil {
			return err
		}
		epoch := rowEpoch
		if mapFloor > epoch {
			epoch = mapFloor
		}
		epoch++
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignments
         SET cell_id = ?, assignment_epoch = ?, lease_expires_at = ?, last_activity_at = ?
         WHERE user_id = ? AND relay_host_id = ?`,
			[]any{EDGE_CELL_ID, epoch, leaseExpiresAt, now, identity.UserID, identity.RelayHostID}); err != nil {
			return err
		}
		// Still under the row lock: the row commits only once the edge holds
		// the host's data.
		pushed, err := e.pushOnto(ctx, transaction, identity, epoch, region)
		if err != nil {
			return err
		}
		warnJSON(map[string]any{
			"event":           "orca_relay_edge_moved",
			"fromCellId":      cellID,
			"assignmentEpoch": pushed,
		})
		answer = e.answer(identity, pushed, leaseExpiresAt)
		return nil
	}, nil)
	if err != nil {
		return nil, err
	}
	return answer, nil
}

// pushOnto mirrors pushOnto: pushes the row just written (epoch `epoch`, still
// uncommitted) with the host's devices. An edge that already holds a newer or
// different epoch names it; the row is re-minted above it once. Any failure
// rolls the move back (503, retry).
func (e *EdgeAssignments) pushOnto(ctx context.Context, transaction database.RelayDatabase, identity Identity, epoch int64, region *relaycontract.RelayRegion) (int64, error) {
	if e.admin == nil {
		return epoch, nil
	}
	rows, err := transaction.Query(ctx,
		`SELECT `+strings.Join(DEVICE_COLUMNS, ", ")+` FROM relay_devices
         WHERE user_id = ? AND relay_host_id = ? ORDER BY relay_device_id`,
		[]any{identity.UserID, identity.RelayHostID})
	if err != nil {
		return 0, err
	}
	devices := make([]EdgeDeviceRow, 0, len(rows))
	for _, row := range rows {
		device, err := deviceRow(row)
		if err != nil {
			return 0, err
		}
		devices = append(devices, device)
	}
	assignmentEpoch := epoch
	for range 2 {
		locationHint := edgeLocationHint(region)
		result, err := e.lockedAssign(ctx, EdgeAssignBody{
			UserID:          identity.UserID,
			RelayHostID:     identity.RelayHostID,
			CellID:          EDGE_CELL_ID,
			AssignmentEpoch: assignmentEpoch,
			Devices:         &devices,
			LocationHint:    &locationHint,
		})
		if err != nil {
			var unavailable *EdgeAdminUnavailableError
			if errors.As(err, &unavailable) {
				return 0, &EdgeMoveDeferredError{Reason: "push_failed"}
			}
			return 0, err
		}
		if result.Outcome == EdgeAssignApplied || result.Outcome == EdgeAssignUnchanged {
			return assignmentEpoch, nil
		}
		above := assignmentEpoch
		if result.AssignmentEpoch > above {
			above = result.AssignmentEpoch
		}
		assignmentEpoch = above + 1
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignments SET assignment_epoch = ? WHERE user_id = ? AND relay_host_id = ?`,
			[]any{assignmentEpoch, identity.UserID, identity.RelayHostID}); err != nil {
			return 0, err
		}
	}
	return 0, &EdgeMoveDeferredError{Reason: "push_failed"}
}

// lockedAssign mirrors lockedAssign: a push made under the row lock. Past
// EDGE_LOCKED_CALLS_MAX in flight the move is deferred at once rather than
// adding another row lock held on a slow edge.
func (e *EdgeAssignments) lockedAssign(ctx context.Context, body EdgeAssignBody) (EdgeAssignResult, error) {
	if e.admin == nil {
		return EdgeAssignResult{}, errors.New("relay_edge_admin_missing")
	}
	e.mutex.Lock()
	if e.lockedCalls >= EDGE_LOCKED_CALLS_MAX {
		e.mutex.Unlock()
		return EdgeAssignResult{}, &EdgeMoveDeferredError{Reason: "edge_busy"}
	}
	e.lockedCalls++
	e.mutex.Unlock()
	defer func() {
		e.mutex.Lock()
		e.lockedCalls--
		e.mutex.Unlock()
	}()
	timeout := EDGE_ADMIN_LOCKED_TIMEOUT_MS
	return e.admin.Assign(ctx, body, &EdgeAdminCallOptions{TimeoutMs: &timeout})
}

// LeaveEdge mirrors leaveEdge: a host on the edge is about to be placed
// elsewhere (cohort off, rollback), so first take its devices back. Returns
// false when the host is not on the edge.
func (e *EdgeAssignments) LeaveEdge(ctx context.Context, identity Identity) (bool, error) {
	if !e.Ready() || e.admin == nil {
		return false, nil
	}
	rows, err := e.database.Query(ctx,
		`SELECT cell_id FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?`,
		[]any{identity.UserID, identity.RelayHostID})
	if err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, nil
	}
	cellID, err := text(rows[0], "cell_id")
	if err != nil {
		return false, err
	}
	if cellID != EDGE_CELL_ID {
		return false, nil
	}
	// The edge is known dead (director/edge.json): no export to wait for.
	if controlFlags(&e.Config).Mode == EdgeControlModeDown {
		return e.skipExport(ctx, identity, "mode_down", nil)
	}
	exported, err := e.admin.ExportHost(ctx, identity.RelayHostID)
	if err != nil {
		var unavailable *EdgeAdminUnavailableError
		if !errors.As(err, &unavailable) {
			return false, err
		}
		now := e.now()
		// Only continuous failures count: a gap longer than
		// EDGE_EXPORT_FAILURE_GAP_MS (desktops retry every 2 s) starts the
		// clock again, so one old failure cannot skip an export on its own.
		e.mutex.Lock()
		if e.exportLastFailureAt == nil || now-*e.exportLastFailureAt > EDGE_EXPORT_FAILURE_GAP_MS {
			e.exportFailingSince = &now
		}
		e.exportLastFailureAt = &now
		since := now
		if e.exportFailingSince != nil {
			since = *e.exportFailingSince
		}
		e.mutex.Unlock()
		failingForMs := now - since
		skipAfter := EDGE_EXPORT_SKIP_AFTER_MS
		if e.Config.ExportSkipAfterMs != nil {
			skipAfter = *e.Config.ExportSkipAfterMs
		}
		if failingForMs < skipAfter {
			return false, &EdgeMoveBusyError{}
		}
		// The edge has been unreachable too long: place the host anyway rather
		// than refusing every ask until the edge is back.
		return e.skipExport(ctx, identity, err.Error(), &failingForMs)
	}
	e.mutex.Lock()
	e.exportFailingSince = nil
	e.exportLastFailureAt = nil
	e.mutex.Unlock()
	if exported.Outcome == "busy" {
		return false, &EdgeMoveBusyError{}
	}
	// An object with no assignment never held this host's data (or was
	// erased): keep Postgres.
	if exported.Assignment == nil {
		return true, nil
	}
	devices := make([]ExportedDevice, 0, len(exported.Devices))
	for _, raw := range exported.Devices {
		parsed, err := ParseExportedDevice(raw)
		if err != nil {
			return false, err
		}
		if parsed.UserID != identity.UserID || parsed.RelayHostID != identity.RelayHostID {
			return false, errors.New("relay_edge_export_foreign_device")
		}
		devices = append(devices, parsed)
	}
	// The edge is the source of truth while the host is there: replace, so
	// revokes carry over.
	err = e.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if _, err := transaction.Query(ctx,
			`DELETE FROM relay_devices WHERE user_id = ? AND relay_host_id = ?`,
			[]any{identity.UserID, identity.RelayHostID}); err != nil {
			return err
		}
		placeholders := make([]string, len(DEVICE_COLUMNS))
		for index := range placeholders {
			placeholders[index] = "?"
		}
		for _, device := range devices {
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_devices (`+strings.Join(DEVICE_COLUMNS, ", ")+`)
           VALUES (`+strings.Join(placeholders, ", ")+`)`,
				device.values()); err != nil {
				return err
			}
		}
		return nil
	}, nil)
	if err != nil {
		return false, err
	}
	warnJSON(map[string]any{"event": "orca_relay_edge_exported", "devices": len(devices)})
	return true, nil
}

// skipExport mirrors skipExport: the host leaves without the edge's copy of
// its devices. The edge was their source of truth and revokes made there are
// unknown, so the Postgres rows are removed rather than resurrected.
func (e *EdgeAssignments) skipExport(ctx context.Context, identity Identity, reason string, failingForMs *int64) (bool, error) {
	removed, err := e.database.Query(ctx,
		`DELETE FROM relay_devices WHERE user_id = ? AND relay_host_id = ? RETURNING relay_device_id`,
		[]any{identity.UserID, identity.RelayHostID})
	if err != nil {
		return false, err
	}
	fields := map[string]any{
		"event":          "orca_relay_edge_export_skipped",
		"reason":         reason,
		"devicesRemoved": len(removed),
	}
	if failingForMs != nil {
		fields["failingForMs"] = *failingForMs
	}
	warnJSON(fields)
	return true, nil
}

// FenceAway mirrors fenceAway: after the host left, tell the edge where it
// went, so its phones get WRONG_CELL (re-resolve) rather than HOST_OFFLINE.
func (e *EdgeAssignments) FenceAway(ctx context.Context, identity Identity, cellID string, assignmentEpoch int64) (bool, error) {
	if e.admin == nil {
		return true, nil
	}
	e.mutex.Lock()
	exportFailing := e.exportFailingSince != nil
	e.mutex.Unlock()
	// An edge whose exports are failing (or that is marked down) gets one try,
	// so a skipped export is not slowed further.
	down := exportFailing || controlFlags(&e.Config).Mode == EdgeControlModeDown
	attempts := int64(3)
	if down {
		attempts = 1
	}
	return fenceEdge(ctx, e.database, e.admin, fenceTarget{
		Identity:        identity,
		CellID:          cellID,
		AssignmentEpoch: assignmentEpoch,
	}, attempts, e.now())
}

func (e *EdgeAssignments) answer(identity Identity, assignmentEpoch int64, leaseExpiresAt int64) *RelayAssignment {
	return &RelayAssignment{
		UserID:          identity.UserID,
		RelayHostID:     identity.RelayHostID,
		CellID:          EDGE_CELL_ID,
		CellURL:         e.Config.CellURL,
		AssignmentEpoch: assignmentEpoch,
		LeaseExpiresAt:  leaseExpiresAt,
	}
}
