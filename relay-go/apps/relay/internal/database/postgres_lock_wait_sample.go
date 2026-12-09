package database

import "context"

// Use application_name (orca-relay/<role>/<cell>) to separate shared-user
// waiters. Follow blockers to root, keeping non-relay intermediates and
// bounding depth for cycles. First referenced relay table labels the wait.
const lockWaitSampleSQL = `
WITH RECURSIVE waiting AS MATERIALIZED (
  SELECT pid, application_name, query, (pg_blocking_pids(pid))[1] AS blocker
  FROM pg_stat_activity
  WHERE datname = current_database() AND wait_event_type = 'Lock'
), chain AS (
  SELECT pid AS waiter, blocker AS pid, 1 AS depth FROM waiting
  UNION ALL
  SELECT chain.waiter, waiting.blocker, chain.depth + 1
  FROM chain JOIN waiting ON waiting.pid = chain.pid
  WHERE chain.depth < 8
), root AS (
  SELECT DISTINCT ON (waiter) waiter, pid FROM chain ORDER BY waiter, depth DESC
)
SELECT split_part(w.application_name, '/', 2) AS waiter_role,
       COALESCE(
         substring(w.query FROM '\m(relay_cells|relay_assignments)\M'),
         'other'
       ) AS waited_table,
       split_part(holder.application_name, '/', 2) AS holder_role,
       COUNT(*) AS waiters
FROM waiting w JOIN root ON root.waiter = w.pid
LEFT JOIN pg_stat_activity holder ON holder.pid = root.pid
WHERE w.application_name LIKE 'orca-relay/%'
GROUP BY 1, 2, 3`

var relayRoles = map[string]struct{}{"director": {}, "cell": {}, "combined": {}}

// DatabaseLockWaitSampleEntry is one row-lock waiter group.
type DatabaseLockWaitSampleEntry struct {
	WaiterRole string
	Table      string
	HolderRole string
	Waiters    int
}

// DatabaseLockWaitSample is one pg_stat_activity sample.
type DatabaseLockWaitSample []DatabaseLockWaitSampleEntry

// ReadPostgresLockWaitSample samples row-lock waiters and the tables they wait
// on.
func ReadPostgresLockWaitSample(ctx context.Context, database RelayDatabase) (DatabaseLockWaitSample, error) {
	rows, err := database.Query(ctx, lockWaitSampleSQL, nil)
	if err != nil {
		return nil, err
	}
	sample := make(DatabaseLockWaitSample, 0, len(rows))
	for _, row := range rows {
		sample = append(sample, DatabaseLockWaitSampleEntry{
			WaiterRole: relayRole(row["waiter_role"]),
			Table:      stringValue(row["waited_table"]),
			HolderRole: relayRole(row["holder_role"]),
			Waiters:    intValue(row["waiters"]),
		})
	}
	return sample, nil
}

// Anything else (an operator session, a finished holder) stays one bounded key.
func relayRole(value any) string {
	if text, ok := value.(string); ok {
		if _, known := relayRoles[text]; known {
			return text
		}
	}
	return "other"
}

func stringValue(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	return ""
}

func intValue(value any) int {
	switch typed := value.(type) {
	case int:
		return typed
	case int32:
		return int(typed)
	case int64:
		return int(typed)
	case float64:
		return int(typed)
	}
	return 0
}
