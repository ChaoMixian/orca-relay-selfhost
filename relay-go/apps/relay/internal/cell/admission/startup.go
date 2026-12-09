package admission

// Port of cloud/apps/relay/src/cell/admission/cell-admission-startup.ts.

import (
	"context"
	"encoding/json"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

// CellAdmissionStartupConfig is the config subset startup reconciliation reads.
type CellAdmissionStartupConfig struct {
	Role  string
	Cells []RelayCellConfig
}

// CellAdmissionStore reconciles cells at startup. The context is the Go
// adaptation of the TS call; the store delegates it to its database.
type CellAdmissionStore interface {
	ReconcileCellsAtStartup(ctx context.Context, cells []RelayCellConfig) error
}

var startupReconcileRetry = database.DatabaseStartupRetryPolicy{
	Attempts:    20,
	WindowMs:    45_000,
	BaseDelayMs: 250,
	// Flat: the contention this waits out is another director's schema lock,
	// which clears on its own schedule rather than easing as the wait grows.
	MaxDelayMs: 250,
	JitterMs:   250,
}

// RoleOwnsAssignmentMaintenance: cell workers share the database but the
// director is the sole authority for global expiry, evacuation, and dead-cell
// maintenance.
func RoleOwnsAssignmentMaintenance(role string) bool {
	return role != "cell"
}

// ReconcileCellAdmissionAtStartup reconciles the cell inventory. Admission is
// operator/director state; a new worker must not enable itself before its
// distinct candidate has passed production preflight.
func ReconcileCellAdmissionAtStartup(ctx context.Context, config CellAdmissionStartupConfig, assignments CellAdmissionStore) error {
	if config.Role == "cell" {
		return nil
	}
	// Reconcile upserts/cap-only updates/bound-change deletes converge even after
	// a lost COMMIT, so retry all transient failures.
	_, err := database.RetryTransientDatabaseStartup(ctx, func() (struct{}, error) {
		return struct{}{}, assignments.ReconcileCellsAtStartup(ctx, config.Cells)
	}, startupReconcileRetry, database.DatabaseStartupRetryObserver{
		OnRecovered: func(attempts int) {
			logEvent(map[string]any{
				"event":    "orca_relay_startup_reconcile_recovered",
				"attempts": attempts,
			})
		},
		OnGaveUp: func(attempts int, _ error, retryable bool) {
			if retryable {
				logEvent(map[string]any{
					"event":    "orca_relay_startup_reconcile_exhausted",
					"attempts": attempts,
				})
			}
		},
	})
	if err != nil {
		return err
	}
	return nil
}

func logEvent(fields map[string]any) {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	println(string(encoded))
}
