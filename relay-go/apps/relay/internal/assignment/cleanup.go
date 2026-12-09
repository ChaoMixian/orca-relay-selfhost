package assignment

// Port of cloud/apps/relay/src/assignment/assignment-cleanup-steps.ts.

import (
	"context"
	"fmt"
)

// AssignmentCleanupStore is the store surface cleanup needs.
type AssignmentCleanupStore interface {
	RefreshRegionalRehomeLeases(ctx context.Context, limit int64) (int64, error)
	CompleteReadyEvacuations(ctx context.Context, limit int64) (int64, error)
	CompleteReadyRegionalRehomes(ctx context.Context, limit int64) (int64, error)
	AbortExpiredEvacuations(ctx context.Context) (int64, error)
	AbortUnarrivedRegionalRehomes(ctx context.Context, limit int64) (int64, error)
	AbortExpiredRegionalRehomes(ctx context.Context, limit int64) (int64, error)
	ReapRegionalRehomeAttempts(ctx context.Context) (int64, error)
	ReleaseExpiredActivityLeases(ctx context.Context) (int64, error)
	PruneReleasedControlReservations(ctx context.Context) (int64, error)
	ReleaseExpiredActivity(ctx context.Context) (int64, error)
	ReleaseExpiredRegionPreferences(ctx context.Context) (int64, error)
	EvacuateDeadCells(ctx context.Context, limit int64) (int64, error)
}

type assignmentCleanupStep struct {
	name string
	run  func(context.Context) (int64, error)
}

func assignmentCleanupSteps(assignments AssignmentCleanupStore) []assignmentCleanupStep {
	return []assignmentCleanupStep{
		{"refresh-regional-rehome-leases", func(ctx context.Context) (int64, error) { return assignments.RefreshRegionalRehomeLeases(ctx, 100) }},
		{"complete-ready-evacuations", func(ctx context.Context) (int64, error) { return assignments.CompleteReadyEvacuations(ctx, 100) }},
		{"complete-ready-regional-rehomes", func(ctx context.Context) (int64, error) { return assignments.CompleteReadyRegionalRehomes(ctx, 10) }},
		{"abort-expired-evacuations", assignments.AbortExpiredEvacuations},
		{"abort-unarrived-regional-rehomes", func(ctx context.Context) (int64, error) { return assignments.AbortUnarrivedRegionalRehomes(ctx, 100) }},
		{"abort-expired-regional-rehomes", func(ctx context.Context) (int64, error) { return assignments.AbortExpiredRegionalRehomes(ctx, 100) }},
		{"reap-regional-rehome-attempts", assignments.ReapRegionalRehomeAttempts},
		{"release-expired-activity-leases", assignments.ReleaseExpiredActivityLeases},
		{"prune-released-control-reservations", assignments.PruneReleasedControlReservations},
		{"release-expired-activity", assignments.ReleaseExpiredActivity},
		{"release-expired-region-preferences", assignments.ReleaseExpiredRegionPreferences},
		{"evacuate-dead-cells", func(ctx context.Context) (int64, error) { return assignments.EvacuateDeadCells(ctx, 100) }},
	}
}

// RunAssignmentCleanup runs every idempotent sweep, isolating failures.
func RunAssignmentCleanup(ctx context.Context, assignments AssignmentCleanupStore, warn func(string)) {
	if warn == nil {
		warn = func(message string) { warnLine(message) }
	}
	for _, step := range assignmentCleanupSteps(assignments) {
		if _, err := step.run(ctx); err != nil {
			warn(fmt.Sprintf("[orca-relay] assignment cleanup failed: %s: %s", step.name, describeRelayFailure(err)))
		}
	}
}

// describeRelayFailure mirrors the error-redaction summary: a message, never a
// stack or a raw error object.
func describeRelayFailure(err error) string {
	if err == nil {
		return "unknown"
	}
	return err.Error()
}
