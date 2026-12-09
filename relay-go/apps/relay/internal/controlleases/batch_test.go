package controlleases

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

func TestOrderedControlRenewalRowsAndParams(t *testing.T) {
	rows := []ControlRenewalRequest{
		{Identity: AssignmentIdentity{UserID: "u2", RelayHostID: "h1"}, ActivityID: "a2", CellID: "c1", ExpiresAt: 20},
		{Identity: AssignmentIdentity{UserID: "u1", RelayHostID: "h2"}, ActivityID: "a1", CellID: "c2", ExpiresAt: 10},
		{Identity: AssignmentIdentity{UserID: "u1", RelayHostID: "h1"}, ActivityID: "a3", CellID: "c3", ExpiresAt: 30},
	}
	ordered := OrderedControlRenewalRows(rows)
	if ordered[0].ActivityID != "a3" || ordered[1].ActivityID != "a1" || ordered[2].ActivityID != "a2" {
		t.Fatalf("ordered = %+v", ordered)
	}
	params := ControlRenewalBatchParams(ordered, 123)
	if len(params) != 7 {
		t.Fatalf("params = %+v", params)
	}
	if users := params[0].([]string); len(users) != 3 || users[0] != "u1" {
		t.Fatalf("users = %v", users)
	}
	if now := params[5].(int64); now != 123 {
		t.Fatalf("now = %d", now)
	}
}

func TestReadControlRenewalOutcomesValidation(t *testing.T) {
	outcomes, err := ReadControlRenewalOutcomes([]database.SqlRow{
		{"row_index": int64(1), "outcome": "renewed"},
		{"row_index": int64(2), "outcome": "assignment_lock_unavailable"},
	}, 2)
	if err != nil || len(outcomes) != 2 || outcomes[0] != ControlRenewalRenewed {
		t.Fatalf("outcomes = %+v err=%v", outcomes, err)
	}
	if _, err := ReadControlRenewalOutcomes([]database.SqlRow{{"row_index": int64(1), "outcome": "renewed"}}, 2); err == nil ||
		err.Error() != "missing_control_renewal_outcome" {
		t.Fatalf("missing error = %v", err)
	}
	if _, err := ReadControlRenewalOutcomes([]database.SqlRow{{"row_index": int64(2), "outcome": "renewed"}}, 1); err == nil ||
		err.Error() != "misordered_control_renewal_outcome" {
		t.Fatalf("misorder error = %v", err)
	}
	if _, err := ReadControlRenewalOutcomes([]database.SqlRow{{"row_index": int64(1), "outcome": "database_error"}}, 1); err == nil ||
		err.Error() != "invalid_control_renewal_outcome" {
		t.Fatalf("invalid error = %v", err)
	}
}

func waitForPending(t *testing.T, batch *ControlRenewalBatch, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		batch.mu.Lock()
		size := len(batch.pending)
		batch.mu.Unlock()
		if size == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("pending did not reach %d", want)
}

func waitForWaiters(t *testing.T, batch *ControlRenewalBatch, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		batch.mu.Lock()
		total := 0
		for _, entry := range batch.pending {
			total += len(entry.waiters)
		}
		batch.mu.Unlock()
		if total == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("waiters did not reach %d", want)
}

func TestControlRenewalBatchMergesSameHostSameActivity(t *testing.T) {
	var mu sync.Mutex
	var batches [][]ControlRenewalRequest
	batch := NewControlRenewalBatch(func(rows []ControlRenewalRequest) ([]ControlRenewalOutcome, error) {
		mu.Lock()
		batches = append(batches, rows)
		mu.Unlock()
		return []ControlRenewalOutcome{ControlRenewalRenewed}, nil
	}, nil, nil)
	identity := AssignmentIdentity{UserID: "u", RelayHostID: "h"}
	errs := make(chan error, 2)
	go func() {
		errs <- batch.Enqueue(context.Background(), ControlRenewalRequest{Identity: identity, ActivityID: "a", CellID: "c", ExpiresAt: 100})
	}()
	go func() {
		errs <- batch.Enqueue(context.Background(), ControlRenewalRequest{Identity: identity, ActivityID: "a", CellID: "c", ExpiresAt: 200})
	}()
	waitForWaiters(t, batch, 2)
	batch.Flush()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(batches) != 1 || len(batches[0]) != 1 || batches[0][0].ExpiresAt != 200 {
		t.Fatalf("batches = %+v", batches)
	}
}

func TestControlRenewalBatchDefersSameHostOtherActivity(t *testing.T) {
	var mu sync.Mutex
	var activityIDs []string
	batch := NewControlRenewalBatch(func(rows []ControlRenewalRequest) ([]ControlRenewalOutcome, error) {
		mu.Lock()
		for _, row := range rows {
			activityIDs = append(activityIDs, row.ActivityID)
		}
		mu.Unlock()
		return []ControlRenewalOutcome{ControlRenewalRenewed}, nil
	}, nil, nil)
	identity := AssignmentIdentity{UserID: "u", RelayHostID: "h"}
	first := make(chan error, 1)
	second := make(chan error, 1)
	go func() {
		first <- batch.Enqueue(context.Background(), ControlRenewalRequest{Identity: identity, ActivityID: "a1", CellID: "c", ExpiresAt: 100})
	}()
	waitForPending(t, batch, 1)
	go func() {
		second <- batch.Enqueue(context.Background(), ControlRenewalRequest{Identity: identity, ActivityID: "a2", CellID: "c", ExpiresAt: 100})
	}()
	deadline := time.Now().Add(time.Second)
	for {
		batch.mu.Lock()
		deferred := len(batch.deferred)
		batch.mu.Unlock()
		if deferred == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("renewal was not deferred")
		}
		time.Sleep(time.Millisecond)
	}
	batch.Flush()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	waitForPending(t, batch, 1)
	batch.Flush()
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(activityIDs) != 2 || activityIDs[0] != "a1" || activityIDs[1] != "a2" {
		t.Fatalf("activityIDs = %v", activityIDs)
	}
}

func TestControlRenewalBatchRoutesOutcomeErrors(t *testing.T) {
	batch := NewControlRenewalBatch(func(rows []ControlRenewalRequest) ([]ControlRenewalOutcome, error) {
		return []ControlRenewalOutcome{ControlRenewalAssignmentNotFound}, nil
	}, nil, nil)
	err := make(chan error, 1)
	go func() {
		err <- batch.Enqueue(context.Background(), ControlRenewalRequest{
			Identity: AssignmentIdentity{UserID: "u", RelayHostID: "h"}, ActivityID: "a", CellID: "c",
		})
	}()
	waitForPending(t, batch, 1)
	batch.Flush()
	if outcome := <-err; outcome == nil || outcome.Error() != "assignment_not_found" {
		t.Fatalf("outcome = %v", outcome)
	}

	failing := NewControlRenewalBatch(func(rows []ControlRenewalRequest) ([]ControlRenewalOutcome, error) {
		return nil, errors.New("boom")
	}, nil, nil)
	err = make(chan error, 1)
	go func() {
		err <- failing.Enqueue(context.Background(), ControlRenewalRequest{
			Identity: AssignmentIdentity{UserID: "u", RelayHostID: "h"}, ActivityID: "a", CellID: "c",
		})
	}()
	waitForPending(t, failing, 1)
	failing.Flush()
	if outcome := <-err; outcome == nil || outcome.Error() != "boom" {
		t.Fatalf("outcome = %v", outcome)
	}
}
