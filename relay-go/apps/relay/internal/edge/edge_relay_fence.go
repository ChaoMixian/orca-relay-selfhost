// Port of cloud/apps/relay/src/edge-relay-fence.ts: fences that did not land.
// After a host leaves the relay edge the director tells the edge where it
// went; until that lands the edge object still claims the host. A failed fence
// is recorded here, so any director's evacuation sweep retries it, always to
// the host's current row, never to the recorded one.

package edge

import (
	"context"
	"errors"
	"sync"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

const (
	// EDGE_FENCE_MAX_ATTEMPTS: retries per pending fence before it is dropped.
	EDGE_FENCE_MAX_ATTEMPTS int64 = 56
	// EDGE_FENCE_RETRY_BASE_MS: first retry one busy sweep after the failure,
	// doubling up to the cap.
	EDGE_FENCE_RETRY_BASE_MS int64 = 60_000
	// EDGE_FENCE_RETRY_MAX_MS caps the doubling.
	EDGE_FENCE_RETRY_MAX_MS int64 = 30 * 60_000
	// EDGE_FENCE_RETRY_BATCH is the pending fences retried per sweep.
	EDGE_FENCE_RETRY_BATCH    int64 = 50
	edgeFenceRetryConcurrency       = 10
)

// EdgeFenceRetryDelayMs mirrors edgeFenceRetryDelayMs.
func EdgeFenceRetryDelayMs(attempts int64) int64 {
	base := attempts - 1
	if base < 0 {
		base = 0
	}
	delay := EDGE_FENCE_RETRY_BASE_MS
	for range base {
		if delay >= EDGE_FENCE_RETRY_MAX_MS {
			break
		}
		delay *= 2
	}
	if delay > EDGE_FENCE_RETRY_MAX_MS {
		return EDGE_FENCE_RETRY_MAX_MS
	}
	return delay
}

func edgeFenceRetryDelayMs(attempts int64) int64 {
	return EdgeFenceRetryDelayMs(attempts)
}

// RecordPendingFence mirrors recordPendingFence. A newer failure for the same
// host replaces the older one and starts its attempts again.
func RecordPendingFence(ctx context.Context, db database.RelayDatabase, identity Identity, cellID string, assignmentEpoch int64, now int64) error {
	_, err := db.Query(ctx,
		`INSERT INTO relay_edge_fence_pending
     (user_id, relay_host_id, cell_id, assignment_epoch, attempts, next_attempt_at)
     VALUES (?, ?, ?, ?, 0, ?)
     ON CONFLICT (user_id, relay_host_id) DO UPDATE SET
       cell_id = excluded.cell_id, assignment_epoch = excluded.assignment_epoch,
       attempts = 0, next_attempt_at = excluded.next_attempt_at`,
		[]any{identity.UserID, identity.RelayHostID, cellID, assignmentEpoch, now + EDGE_FENCE_RETRY_BASE_MS})
	return err
}

func recordPendingFence(ctx context.Context, db database.RelayDatabase, identity Identity, cellID string, assignmentEpoch int64, now int64) error {
	return RecordPendingFence(ctx, db, identity, cellID, assignmentEpoch, now)
}

// fenceTarget is Identity plus the placement a fence names.
type fenceTarget struct {
	Identity
	CellID          string
	AssignmentEpoch int64
}

// assignFence mirrors assignFence. `conflict` means the edge holds this very
// epoch for another placement; the fence goes once more one epoch above.
func assignFence(ctx context.Context, admin EdgeAdmin, fence fenceTarget) (EdgeAssignResult, error) {
	first, err := admin.Assign(ctx, EdgeAssignBody{
		UserID:          fence.UserID,
		RelayHostID:     fence.RelayHostID,
		CellID:          fence.CellID,
		AssignmentEpoch: fence.AssignmentEpoch,
	}, nil)
	if err != nil {
		return EdgeAssignResult{}, err
	}
	if first.Outcome != EdgeAssignConflict || first.AssignmentEpoch != fence.AssignmentEpoch {
		return EdgeAssignResult{Outcome: first.Outcome, AssignmentEpoch: fence.AssignmentEpoch}, nil
	}
	above := fence.AssignmentEpoch + 1
	second, err := admin.Assign(ctx, EdgeAssignBody{
		UserID:          fence.UserID,
		RelayHostID:     fence.RelayHostID,
		CellID:          fence.CellID,
		AssignmentEpoch: above,
	}, nil)
	if err != nil {
		return EdgeAssignResult{}, err
	}
	warnJSON(map[string]any{
		"event":           "orca_relay_edge_fence_above_conflict",
		"outcome":         string(second.Outcome),
		"assignmentEpoch": above,
	})
	return EdgeAssignResult{Outcome: second.Outcome, AssignmentEpoch: above}, nil
}

// FenceEdge mirrors fenceEdge: the fence right after a host left. Anything but
// applied/unchanged fails; the failure is logged and recorded for retry.
// Returns whether the fence landed.
func FenceEdge(ctx context.Context, db database.RelayDatabase, admin EdgeAdmin, fence fenceTarget, attempts int64, now int64) (bool, error) {
	cellID := fence.CellID
	assignmentEpoch := fence.AssignmentEpoch
	outcome := EdgeAssignOutcome("unavailable")
	for range attempts {
		result, err := assignFence(ctx, admin, fence)
		if err != nil {
			var unavailable *EdgeAdminUnavailableError
			if !errors.As(err, &unavailable) {
				return false, err
			}
			outcome = EdgeAssignOutcome(err.Error())
		} else {
			outcome = result.Outcome
		}
		if outcome == EdgeAssignApplied || outcome == EdgeAssignUnchanged {
			return true, nil
		}
		// The same epoch stays stale; only a later move (a newer epoch) can land.
		if outcome == EdgeAssignStale {
			break
		}
	}
	errorJSON(map[string]any{
		"event":           "orca_relay_edge_fence_failed",
		"outcome":         string(outcome),
		"cellId":          cellID,
		"assignmentEpoch": assignmentEpoch,
	})
	if err := recordPendingFence(ctx, db, fence.Identity, cellID, assignmentEpoch, now); err != nil {
		// Best effort, like the fence itself: the host is already placed and its
		// answer still goes out.
		errorJSON(map[string]any{
			"event":  "orca_relay_edge_fence_record_failed",
			"reason": errorMessage(err),
		})
	}
	return false, nil
}

func fenceEdge(ctx context.Context, db database.RelayDatabase, admin EdgeAdmin, fence fenceTarget, attempts int64, now int64) (bool, error) {
	return FenceEdge(ctx, db, admin, fence, attempts, now)
}

// RetryPendingFences mirrors retryPendingFences: one pass over the due pending
// fences. Returns whether any pending fence is left.
func RetryPendingFences(ctx context.Context, db database.RelayDatabase, admin EdgeAdmin, edgeCellID string, now func() int64) (bool, error) {
	due, err := db.Query(ctx,
		`SELECT user_id, relay_host_id, attempts, next_attempt_at FROM relay_edge_fence_pending
     WHERE next_attempt_at <= ? ORDER BY next_attempt_at LIMIT ?`,
		[]any{now(), EDGE_FENCE_RETRY_BATCH})
	if err != nil {
		return false, err
	}
	err = forEachBounded(due, edgeFenceRetryConcurrency, func(row map[string]any) error {
		userID, err := text(row, "user_id")
		if err != nil {
			return err
		}
		relayHostID, err := text(row, "relay_host_id")
		if err != nil {
			return err
		}
		identity := Identity{UserID: userID, RelayHostID: relayHostID}
		attempts, err := integer(row, "attempts")
		if err != nil {
			return err
		}
		attempts++
		previousAttempts := attempts - 1
		nextAttemptAt, err := integer(row, "next_attempt_at")
		if err != nil {
			return err
		}
		// Claim the attempt: a director that read the same row loses here and
		// skips it.
		claimed, err := db.Query(ctx,
			`UPDATE relay_edge_fence_pending SET attempts = ?, next_attempt_at = ?
       WHERE user_id = ? AND relay_host_id = ? AND attempts = ? AND next_attempt_at = ?
       RETURNING attempts`,
			[]any{attempts, now() + edgeFenceRetryDelayMs(attempts), identity.UserID, identity.RelayHostID,
				previousAttempts, nextAttemptAt})
		if err != nil {
			return err
		}
		if len(claimed) != 1 {
			return nil
		}
		result, err := retryOne(ctx, db, admin, edgeCellID, identity, attempts)
		if err != nil {
			return err
		}
		if result != "failed" || attempts >= EDGE_FENCE_MAX_ATTEMPTS {
			// Only the claimed record: a newer failure recorded meanwhile
			// restarted at attempts = 0.
			if _, err := db.Query(ctx,
				`DELETE FROM relay_edge_fence_pending WHERE user_id = ? AND relay_host_id = ? AND attempts = ?`,
				[]any{identity.UserID, identity.RelayHostID, attempts}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	remaining, err := db.Query(ctx, `SELECT attempts FROM relay_edge_fence_pending LIMIT 1`, nil)
	if err != nil {
		return false, err
	}
	return len(remaining) > 0, nil
}

func retryPendingFences(ctx context.Context, db database.RelayDatabase, admin EdgeAdmin, edgeCellID string, now func() int64) (bool, error) {
	return RetryPendingFences(ctx, db, admin, edgeCellID, now)
}

// retryOne fences the edge to the host's CURRENT row; a host that is back on
// the edge (or has no row) needs no fence, since its next move away fences
// again.
func retryOne(ctx context.Context, db database.RelayDatabase, admin EdgeAdmin, edgeCellID string, identity Identity, attempts int64) (string, error) {
	rows, err := db.Query(ctx,
		`SELECT cell_id, assignment_epoch FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?`,
		[]any{identity.UserID, identity.RelayHostID})
	if err != nil {
		return "", err
	}
	if len(rows) == 0 {
		return "dropped", nil
	}
	row := rows[0]
	cellID, err := text(row, "cell_id")
	if err != nil {
		return "", err
	}
	if cellID == edgeCellID {
		return "dropped", nil
	}
	assignmentEpoch, err := integer(row, "assignment_epoch")
	if err != nil {
		return "", err
	}
	result, err := assignFence(ctx, admin, fenceTarget{
		Identity:        identity,
		CellID:          cellID,
		AssignmentEpoch: assignmentEpoch,
	})
	outcome := EdgeAssignOutcome("unavailable")
	if err != nil {
		var unavailable *EdgeAdminUnavailableError
		if !errors.As(err, &unavailable) {
			return "", err
		}
		outcome = EdgeAssignOutcome(err.Error())
	} else {
		outcome = result.Outcome
	}
	if outcome == EdgeAssignApplied || outcome == EdgeAssignUnchanged {
		warnJSON(map[string]any{
			"event":           "orca_relay_edge_fence_retried",
			"outcome":         string(outcome),
			"cellId":          cellID,
			"assignmentEpoch": assignmentEpoch,
			"attempts":        attempts,
		})
		return "landed", nil
	}
	errorJSON(map[string]any{
		"event":           "orca_relay_edge_fence_failed",
		"outcome":         string(outcome),
		"cellId":          cellID,
		"assignmentEpoch": assignmentEpoch,
		"attempts":        attempts,
		"retry":           true,
	})
	if attempts >= EDGE_FENCE_MAX_ATTEMPTS {
		// The record is dropped: the edge keeps claiming the host until it
		// moves again.
		errorJSON(map[string]any{
			"event":           "orca_relay_edge_fence_abandoned",
			"outcome":         string(outcome),
			"cellId":          cellID,
			"assignmentEpoch": assignmentEpoch,
			"attempts":        attempts,
		})
	}
	return "failed", nil
}

// forEachBounded runs task over items with at most limit in flight. A throw
// does not stop the other workers; the first one is returned once all have
// settled.
func forEachBounded[T any](items []T, limit int, task func(item T) error) error {
	next := 0
	var mutex sync.Mutex
	var firstError error
	worker := func() {
		for {
			mutex.Lock()
			if next >= len(items) {
				mutex.Unlock()
				return
			}
			item := items[next]
			next++
			mutex.Unlock()
			if err := task(item); err != nil {
				mutex.Lock()
				if firstError == nil {
					firstError = err
				}
				mutex.Unlock()
			}
		}
	}
	workers := limit
	if len(items) < workers {
		workers = len(items)
	}
	var waitGroup sync.WaitGroup
	for range workers {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			worker()
		}()
	}
	waitGroup.Wait()
	return firstError
}
