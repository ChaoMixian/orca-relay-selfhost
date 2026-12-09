package database

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const commitFinalTestTable = "relay_commit_final_write_test"

func commitFinalCounterUpdate() string {
	return `UPDATE ` + commitFinalTestTable + ` SET n = n + ?
  WHERE id = ? AND (? <= 0 OR n + ? <= cap)
  RETURNING id`
}

func commitFinalCounterParams(id string, delta int64) []any {
	return []any{delta, id, delta, delta}
}

func boolPtr(value bool) *bool { return &value }

func resetCommitFinalTable(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	if _, err := admin.Exec(ctx, `DELETE FROM `+commitFinalTestTable); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `DELETE FROM `+commitFinalTestTable+`_log`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx,
		`INSERT INTO `+commitFinalTestTable+` (id, n, cap) VALUES ('a', 0, 2), ('b', 0, 2), ('it''s', 0, 2)`); err != nil {
		t.Fatal(err)
	}
}

func commitFinalCounter(t *testing.T, ctx context.Context, admin *pgx.Conn, id string) int64 {
	t.Helper()
	var value int64
	if err := admin.QueryRow(ctx, `SELECT n FROM `+commitFinalTestTable+` WHERE id = $1`, id).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func commitFinalLogged(t *testing.T, ctx context.Context, admin *pgx.Conn) int64 {
	t.Helper()
	var value int64
	if err := admin.QueryRow(ctx, `SELECT count(*) AS c FROM `+commitFinalTestTable+`_log`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

// The counter write and COMMIT travel as one simple-query message. These pin
// the outcomes callers rely on: a server error means COMMIT never ran, and only
// a lost connection leaves the outcome unknown.
func TestPostgresCounterWriteCommittedInSameRoundTrip(t *testing.T) {
	databaseURL := os.Getenv("ORCA_RELAY_TEST_POSTGRES_URL")
	if databaseURL == "" {
		t.Skip("ORCA_RELAY_TEST_POSTGRES_URL is not configured")
	}
	ctx := context.Background()
	database, err := OpenRelayDatabase(ctx, RelayDatabaseOpenInput{DatabaseURL: databaseURL})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	admin, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	if _, err := admin.Exec(ctx,
		`CREATE TABLE IF NOT EXISTS `+commitFinalTestTable+` (id TEXT PRIMARY KEY, n BIGINT NOT NULL, cap BIGINT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx,
		`CREATE TABLE IF NOT EXISTS `+commitFinalTestTable+`_log (id TEXT NOT NULL, note TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = admin.Exec(context.Background(), `DROP TABLE IF EXISTS `+commitFinalTestTable)
		_, _ = admin.Exec(context.Background(), `DROP TABLE IF EXISTS `+commitFinalTestTable+`_log`)
	}()
	counterUpdate := commitFinalCounterUpdate()

	t.Run("commits the earlier statements and the final counter atomically", func(t *testing.T) {
		resetCommitFinalTable(t, ctx, admin)
		committed := false
		err := database.Transaction(ctx, func(ctx context.Context, transaction RelayDatabase) error {
			if _, err := transaction.Query(ctx,
				`INSERT INTO `+commitFinalTestTable+`_log (id, note) VALUES (?, ?)`, []any{"a", "x"}); err != nil {
				return err
			}
			result, err := CommitWithFinalWrite(ctx, transaction, counterUpdate, commitFinalCounterParams("it's", 1))
			if err != nil {
				return err
			}
			committed = result
			return nil
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !committed {
			t.Fatal("expected a committed counter write")
		}
		if got := commitFinalCounter(t, ctx, admin, "it's"); got != 1 {
			t.Fatalf("got counter %d, want 1", got)
		}
		if got := commitFinalLogged(t, ctx, admin); got != 1 {
			t.Fatalf("got log rows %d, want 1", got)
		}
	})

	t.Run("rolls back over cap and lets the caller read the row outside the transaction", func(t *testing.T) {
		resetCommitFinalTable(t, ctx, admin)
		if _, err := admin.Exec(ctx, `UPDATE `+commitFinalTestTable+` SET n = 2 WHERE id = 'a'`); err != nil {
			t.Fatal(err)
		}
		attempts := 0
		read := ""
		err := database.Transaction(ctx, func(ctx context.Context, transaction RelayDatabase) error {
			attempts++
			if _, err := transaction.Query(ctx,
				`INSERT INTO `+commitFinalTestTable+`_log (id, note) VALUES (?, ?)`, []any{"a", "x"}); err != nil {
				return err
			}
			committed, err := CommitWithFinalWrite(ctx, transaction, counterUpdate, commitFinalCounterParams("a", 1))
			if err != nil {
				return err
			}
			if committed {
				read = "committed"
				return nil
			}
			// Already rolled back, so this runs outside the aborted transaction.
			rows, err := transaction.Query(ctx, `SELECT id FROM `+commitFinalTestTable+` WHERE id = ?`, []any{"a"})
			if err != nil {
				return err
			}
			if len(rows) > 0 {
				read = "over-cap"
			} else {
				read = "missing"
			}
			return nil
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if read != "over-cap" {
			t.Fatalf("got %q, want over-cap", read)
		}
		if attempts != 1 {
			t.Fatalf("got %d attempts, want 1", attempts)
		}
		if got := commitFinalCounter(t, ctx, admin, "a"); got != 2 {
			t.Fatalf("got counter %d, want 2", got)
		}
		if got := commitFinalLogged(t, ctx, admin); got != 0 {
			t.Fatalf("got log rows %d, want 0", got)
		}
	})

	t.Run("retries a deadlock raised by the fused message and commits once", func(t *testing.T) {
		resetCommitFinalTable(t, ctx, admin)
		sequence := commitFinalTestTable + "_retry_sequence"
		trigger := commitFinalTestTable + "_retry_trigger"
		function := commitFinalTestTable + "_retry"
		cleanup := func() {
			_, _ = admin.Exec(ctx, `DROP TRIGGER IF EXISTS `+trigger+` ON `+commitFinalTestTable)
			_, _ = admin.Exec(ctx, `DROP FUNCTION IF EXISTS `+function+`()`)
			_, _ = admin.Exec(ctx, `DROP SEQUENCE IF EXISTS `+sequence)
		}
		cleanup()
		defer cleanup()
		if _, err := admin.Exec(ctx, `CREATE SEQUENCE `+sequence); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, `CREATE FUNCTION `+function+`() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          IF nextval('`+sequence+`') = 1 THEN
            RAISE EXCEPTION 'injected fused deadlock' USING ERRCODE = '40P01';
          END IF;
          RETURN NEW;
        END $$`); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, `CREATE TRIGGER `+trigger+` BEFORE UPDATE ON `+commitFinalTestTable+`
        FOR EACH ROW EXECUTE FUNCTION `+function+`()`); err != nil {
			t.Fatal(err)
		}
		attempts := 0
		committed := false
		err := database.Transaction(ctx, func(ctx context.Context, transaction RelayDatabase) error {
			attempts++
			if _, err := transaction.Query(ctx,
				`INSERT INTO `+commitFinalTestTable+`_log (id, note) VALUES (?, ?)`, []any{"a", "retry"}); err != nil {
				return err
			}
			result, err := CommitWithFinalWrite(ctx, transaction, counterUpdate, commitFinalCounterParams("a", 1))
			committed = result
			return err
		}, &RelayTransactionOptions{ReportRetries: boolPtr(false)})
		if err != nil {
			t.Fatal(err)
		}
		if !committed {
			t.Fatal("expected a committed counter write")
		}
		if attempts != 2 {
			t.Fatalf("got %d attempts, want 2", attempts)
		}
		if got := commitFinalCounter(t, ctx, admin, "a"); got != 1 {
			t.Fatalf("got counter %d, want 1", got)
		}
		if got := commitFinalLogged(t, ctx, admin); got != 1 {
			t.Fatalf("got log rows %d, want 1", got)
		}
		var lastValue int64
		if err := admin.QueryRow(ctx, `SELECT last_value FROM `+sequence).Scan(&lastValue); err != nil {
			t.Fatal(err)
		}
		if lastValue != 2 {
			t.Fatalf("got sequence %d, want 2", lastValue)
		}
	})

	t.Run("retries a lock timeout raised by the fused message", func(t *testing.T) {
		resetCommitFinalTable(t, ctx, admin)
		attempts := 0
		blocker, err := pgx.Connect(ctx, databaseURL)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = blocker.Close(context.Background()) }()
		if _, err := blocker.Exec(ctx, "BEGIN"); err != nil {
			t.Fatal(err)
		}
		if _, err := blocker.Exec(ctx,
			`SELECT n FROM `+commitFinalTestTable+` WHERE id = 'a' FOR UPDATE`); err != nil {
			t.Fatal(err)
		}
		committed := false
		err = database.Transaction(ctx, func(ctx context.Context, transaction RelayDatabase) error {
			attempts++
			if attempts == 2 {
				if _, err := blocker.Exec(ctx, "COMMIT"); err != nil {
					return err
				}
			}
			result, err := CommitWithFinalWrite(ctx, transaction, counterUpdate, commitFinalCounterParams("a", 1))
			committed = result
			return err
		}, &RelayTransactionOptions{ReportRetries: boolPtr(false)})
		if err != nil {
			t.Fatal(err)
		}
		if !committed {
			t.Fatal("expected a committed counter write")
		}
		if attempts != 2 {
			t.Fatalf("got %d attempts, want 2", attempts)
		}
		if got := commitFinalCounter(t, ctx, admin, "a"); got != 1 {
			t.Fatalf("got counter %d, want 1", got)
		}
	})

	t.Run("never retries when the connection is lost under the fused message", func(t *testing.T) {
		resetCommitFinalTable(t, ctx, admin)
		attempts := 0
		pid := int64(0)
		blocker, err := pgx.Connect(ctx, databaseURL)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = blocker.Close(context.Background()) }()
		if _, err := blocker.Exec(ctx, "BEGIN"); err != nil {
			t.Fatal(err)
		}
		if _, err := blocker.Exec(ctx,
			`SELECT n FROM `+commitFinalTestTable+` WHERE id = 'a' FOR UPDATE`); err != nil {
			t.Fatal(err)
		}
		finished := make(chan error, 1)
		go func() {
			finished <- database.Transaction(ctx, func(ctx context.Context, transaction RelayDatabase) error {
				attempts++
				rows, err := transaction.Query(ctx, `SELECT pg_backend_pid() AS pid`, nil)
				if err != nil {
					return err
				}
				if len(rows) > 0 {
					pid = int64(intValue(rows[0]["pid"]))
				}
				_, err = CommitWithFinalWrite(ctx, transaction, counterUpdate, commitFinalCounterParams("a", 1))
				return err
			}, nil)
		}()
		pollDeadline := time.Now().Add(2 * time.Second)
		waiting := false
		for time.Now().Before(pollDeadline) {
			if pid == 0 {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			var count int64
			err := admin.QueryRow(ctx,
				`SELECT count(*) FROM pg_stat_activity
          WHERE pid = $1 AND wait_event_type = 'Lock' AND query LIKE '%; COMMIT'`, pid).Scan(&count)
			if err != nil {
				t.Fatal(err)
			}
			if count == 1 {
				waiting = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !waiting {
			t.Fatal("fused commit never showed as a lock waiter")
		}
		var terminated bool
		if err := admin.QueryRow(ctx, `SELECT pg_terminate_backend($1) AS terminated`, pid).Scan(&terminated); err != nil {
			t.Fatal(err)
		}
		if !terminated {
			t.Fatal("expected pg_terminate_backend to succeed")
		}
		result := <-finished
		if errorCodeOf(result) != "57P01" {
			t.Fatalf("got error %v, want 57P01", result)
		}
		_, _ = blocker.Exec(ctx, "ROLLBACK")
		if attempts != 1 {
			t.Fatalf("got %d attempts, want 1", attempts)
		}
		if got := commitFinalCounter(t, ctx, admin, "a"); got != 0 {
			t.Fatalf("got counter %d, want 0", got)
		}
		rows, err := database.Query(ctx, `SELECT 1 AS one`, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || intValue(rows[0]["one"]) != 1 {
			t.Fatalf("got rows %v", rows)
		}
	})

	t.Run("refuses a statement after the fused commit", func(t *testing.T) {
		resetCommitFinalTable(t, ctx, admin)
		err := database.Transaction(ctx, func(ctx context.Context, transaction RelayDatabase) error {
			if _, err := CommitWithFinalWrite(ctx, transaction, counterUpdate, commitFinalCounterParams("a", 1)); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`INSERT INTO `+commitFinalTestTable+`_log (id, note) VALUES (?, ?)`, []any{"a", "late"}); err != nil {
				return err
			}
			return nil
		}, nil)
		if err == nil || err.Error() != "postgres_transaction_already_committed" {
			t.Fatalf("got error %v, want postgres_transaction_already_committed", err)
		}
		if got := commitFinalCounter(t, ctx, admin, "a"); got != 1 {
			t.Fatalf("got counter %d, want 1", got)
		}
		if got := commitFinalLogged(t, ctx, admin); got != 0 {
			t.Fatalf("got log rows %d, want 0", got)
		}
	})
}
