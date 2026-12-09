package clouddatabase

// Port of cloud/packages/cloud-database/src/cloud-database-after-commit.test.ts.

import (
	"context"
	"os"
	"testing"
)

func afterCommitDialects(t *testing.T) []struct {
	name string
	open func() (CloudDatabase, error)
} {
	t.Helper()
	dialects := []struct {
		name string
		open func() (CloudDatabase, error)
	}{
		{
			name: "sqlite",
			open: func() (CloudDatabase, error) {
				return OpenInMemoryCloudDatabase(context.Background(), nil)
			},
		},
	}
	if databaseURL := os.Getenv("ORCA_CLOUD_DATABASE_TEST_URL"); databaseURL != "" {
		dialects = append(dialects, struct {
			name string
			open func() (CloudDatabase, error)
		}{
			name: "postgres",
			open: func() (CloudDatabase, error) {
				return OpenCloudDatabase(context.Background(), OpenCloudDatabaseInput{
					Service:          "after-commit-test",
					SchemaStatements: nil,
					DatabaseURL:      databaseURL,
					DataDir:          t.TempDir(),
				})
			},
		})
	}
	return dialects
}

func TestAfterCommitRunsOnceAfterCommitJoinsNestedAndSurvivesThrowingCallback(t *testing.T) {
	for _, dialect := range afterCommitDialects(t) {
		t.Run(dialect.name, func(t *testing.T) {
			ctx := context.Background()
			database, err := dialect.open()
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer database.Close()

			events := make([]string, 0, 3)
			var handle CloudDatabase
			err = database.Transaction(ctx, func(transaction CloudDatabase) error {
				handle = transaction
				if err := transaction.AfterCommit(func() { panic("boom") }); err != nil {
					return err
				}
				if err := transaction.AfterCommit(func() { events = append(events, "outer") }); err != nil {
					return err
				}
				return transaction.Transaction(ctx, func(inner CloudDatabase) error {
					return inner.AfterCommit(func() { events = append(events, "nested") })
				})
			})
			if err != nil {
				t.Fatalf("transaction: %v", err)
			}
			want := []string{"outer", "nested"}
			if len(events) != len(want) || events[0] != want[0] || events[1] != want[1] {
				t.Fatalf("events = %v, want %v", events, want)
			}
			if err := handle.AfterCommit(func() {}); err != ErrAfterCommitRequiresOpenTransaction {
				t.Fatalf("after commit on transaction = %v", err)
			}
			if err := database.AfterCommit(func() {}); err != ErrAfterCommitRequiresTransaction {
				t.Fatalf("after commit on database = %v", err)
			}
		})
	}
}

func TestAfterCommitRunsNothingOnRollback(t *testing.T) {
	for _, dialect := range afterCommitDialects(t) {
		t.Run(dialect.name, func(t *testing.T) {
			ctx := context.Background()
			database, err := dialect.open()
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			defer database.Close()

			ran := false
			err = database.Transaction(ctx, func(transaction CloudDatabase) error {
				if err := transaction.AfterCommit(func() { ran = true }); err != nil {
					return err
				}
				return errRollback
			})
			if err != errRollback {
				t.Fatalf("transaction error = %v", err)
			}
			if ran {
				t.Fatal("afterCommit ran on rollback")
			}
		})
	}
}

var errRollback = &testError{"rollback"}

type testError struct{ message string }

func (e *testError) Error() string { return e.message }

func TestAfterCommitPostgresRetryDropsEarlierAttempts(t *testing.T) {
	databaseURL := os.Getenv("ORCA_CLOUD_DATABASE_TEST_URL")
	if databaseURL == "" {
		t.Skip("ORCA_CLOUD_DATABASE_TEST_URL not set")
	}
	ctx := context.Background()
	database, err := OpenCloudDatabase(ctx, OpenCloudDatabaseInput{
		Service:          "after-commit-test",
		SchemaStatements: nil,
		DatabaseURL:      databaseURL,
		DataDir:          t.TempDir(),
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer database.Close()
	ran := make([]int, 0)
	attempt := 0
	err = database.Transaction(ctx, func(transaction CloudDatabase) error {
		attempt++
		current := attempt
		if err := transaction.AfterCommit(func() { ran = append(ran, current) }); err != nil {
			return err
		}
		if current == 1 {
			return &pgError{code: "40001", message: "serialization"}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("transaction: %v", err)
	}
	if len(ran) != 1 || ran[0] != 2 {
		t.Fatalf("ran = %v, want [2]", ran)
	}
}

type pgError struct {
	code    string
	message string
}

func (e *pgError) Error() string { return e.message }
func (e *pgError) Code() string  { return e.code }

func TestAfterCommitPostgresCommitOfAbortedTransactionRunsNothing(t *testing.T) {
	databaseURL := os.Getenv("ORCA_CLOUD_DATABASE_TEST_URL")
	if databaseURL == "" {
		t.Skip("ORCA_CLOUD_DATABASE_TEST_URL not set")
	}
	ctx := context.Background()
	database, err := OpenCloudDatabase(ctx, OpenCloudDatabaseInput{
		Service:          "after-commit-test",
		SchemaStatements: nil,
		DatabaseURL:      databaseURL,
		DataDir:          t.TempDir(),
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer database.Close()
	ran := false
	err = database.Transaction(ctx, func(transaction CloudDatabase) error {
		if err := transaction.AfterCommit(func() { ran = true }); err != nil {
			return err
		}
		_, _ = transaction.Query(ctx, "SELECT 1/0")
		return nil
	})
	if err != nil {
		t.Fatalf("transaction: %v", err)
	}
	if ran {
		t.Fatal("afterCommit ran for an aborted transaction")
	}
}
