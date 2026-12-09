package assignment

// Port of cloud/apps/relay/src/assignment/reserve-placement/reserve-ledger-writer.ts.

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

const (
	ReserveLedgerFlushMS     = 250
	ReserveLedgerQueueMax    = 200_000
	reserveLedgerBatch       = 500
	reserveLedgerRetryBaseMS = 250
	reserveLedgerRetryMaxMS  = 5_000
	reserveLedgerSummaryMS   = 60_000
)

// LedgerEntry is one mirror write.
type LedgerEntry struct {
	UserID      string
	RelayHostID string
	CellID      string
	Epoch       int64
}

// ReserveLedgerWriter mirrors booked joins to relay_assignments.
type ReserveLedgerWriter struct {
	database database.RelayDatabase
	input    ReserveLedgerWriterOptions

	mutex     sync.Mutex
	queue     []LedgerEntry
	flushing  bool
	failures  int64
	retryAt   int64
	timer     *time.Ticker
	stopCh    chan struct{}
	dropped   int64
	written   int64
	summaryAt int64
}

// ReserveLedgerWriterOptions configures the writer.
type ReserveLedgerWriterOptions struct {
	Now      func() int64
	QueueMax *int64
	Log      func(string)
}

// NewReserveLedgerWriter constructs a writer.
func NewReserveLedgerWriter(db database.RelayDatabase, input ReserveLedgerWriterOptions) *ReserveLedgerWriter {
	writer := &ReserveLedgerWriter{database: db, input: input}
	writer.summaryAt = writer.now()
	return writer
}

func (w *ReserveLedgerWriter) now() int64 {
	if w.input.Now != nil {
		return w.input.Now()
	}
	return nowMillis()
}

// Start begins the flush interval.
func (w *ReserveLedgerWriter) Start() {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if w.timer != nil {
		return
	}
	w.timer = time.NewTicker(ReserveLedgerFlushMS * time.Millisecond)
	w.stopCh = make(chan struct{})
	go func(ticker *time.Ticker, stop chan struct{}) {
		for {
			select {
			case <-ticker.C:
				_ = w.Flush(context.Background())
			case <-stop:
				return
			}
		}
	}(w.timer, w.stopCh)
}

// Stop ends the flush interval.
func (w *ReserveLedgerWriter) Stop() {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if w.timer != nil {
		w.timer.Stop()
		close(w.stopCh)
	}
	w.timer = nil
	w.stopCh = nil
}

// Enqueue queues an entry, dropping oldest on overflow.
func (w *ReserveLedgerWriter) Enqueue(entry LedgerEntry) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	w.queue = append(w.queue, entry)
	max := int64(ReserveLedgerQueueMax)
	if w.input.QueueMax != nil {
		max = *w.input.QueueMax
	}
	if int64(len(w.queue)) > max {
		excess := int64(len(w.queue)) - max
		w.queue = append([]LedgerEntry{}, w.queue[excess:]...)
		w.dropped += excess
	}
}

// Pending is the queued row count.
func (w *ReserveLedgerWriter) Pending() int {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	return len(w.queue)
}

// Flush writes one batch, single-flight.
func (w *ReserveLedgerWriter) Flush(ctx context.Context) error {
	w.mutex.Lock()
	if w.flushing || len(w.queue) == 0 || w.now() < w.retryAt {
		w.mutex.Unlock()
		w.logSummary()
		return nil
	}
	w.flushing = true
	batch := append([]LedgerEntry{}, w.queue[:minInt(len(w.queue), reserveLedgerBatch)]...)
	w.mutex.Unlock()

	err := w.write(ctx, batch)
	w.mutex.Lock()
	if err != nil {
		w.failures++
		delay := int64(reserveLedgerRetryBaseMS)
		if w.failures > 1 {
			delay = minInt64(reserveLedgerRetryMaxMS, reserveLedgerRetryBaseMS*int64(math.Pow(2, float64(w.failures-1))))
		}
		w.retryAt = w.now() + delay
	} else {
		w.queue = w.queue[minInt(len(w.queue), len(batch)):]
		w.written += int64(len(batch))
		w.failures = 0
		w.retryAt = 0
	}
	w.flushing = false
	w.mutex.Unlock()
	w.logSummary()
	return err
}

func (w *ReserveLedgerWriter) write(ctx context.Context, batch []LedgerEntry) error {
	latest := make(map[string]LedgerEntry, len(batch))
	order := make([]string, 0, len(batch))
	for _, entry := range batch {
		key := assignmentKey(entry.UserID, entry.RelayHostID)
		known, present := latest[key]
		if !present {
			order = append(order, key)
		}
		if !present || entry.Epoch > known.Epoch {
			latest[key] = entry
		}
	}
	entries := make([]LedgerEntry, 0, len(order))
	for _, key := range order {
		entries = append(entries, latest[key])
	}
	return w.upsert(ctx, entries)
}

func (w *ReserveLedgerWriter) upsert(ctx context.Context, entries []LedgerEntry) error {
	if len(entries) == 0 {
		return nil
	}
	now := w.now()
	rows := make([]string, len(entries))
	for index := range rows {
		rows[index] = "(?, ?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0)"
	}
	zeroOnMove := func(column string) string {
		return column + ` = CASE WHEN relay_assignments.cell_id = excluded.cell_id
         THEN relay_assignments.` + column + ` ELSE 0 END`
	}
	columns := []string{"reserved_controls", "reserved_splices", "reserved_invites", "pending_installs", "pending_confirmations", "migration_leases"}
	moves := make([]string, len(columns))
	for index, column := range columns {
		moves[index] = zeroOnMove(column)
	}
	params := make([]any, 0, len(entries)*6)
	for _, entry := range entries {
		params = append(params, entry.UserID, entry.RelayHostID, entry.CellID, entry.Epoch, now, now)
	}
	_, err := w.database.Query(ctx,
		`INSERT INTO relay_assignments
       (user_id, relay_host_id, cell_id, assignment_epoch, lease_expires_at, last_activity_at,
        reserved_controls, reserved_splices, reserved_invites, pending_installs,
        pending_confirmations, migration_leases)
       VALUES `+strings.Join(rows, ", ")+`
       ON CONFLICT (user_id, relay_host_id) DO UPDATE SET
         `+strings.Join(moves, ",\n         ")+`,
         cell_id = excluded.cell_id,
         assignment_epoch = excluded.assignment_epoch,
         last_activity_at = excluded.last_activity_at
       WHERE relay_assignments.assignment_epoch < excluded.assignment_epoch`, params)
	return err
}

// ReadRows reads mirrored rows in batches.
func (w *ReserveLedgerWriter) ReadRows(ctx context.Context, hosts []AssignmentIdentity) (map[string]struct {
	CellID string
	Epoch  int64
}, error) {
	result := make(map[string]struct {
		CellID string
		Epoch  int64
	})
	for start := 0; start < len(hosts); start += reserveLedgerBatch {
		end := minInt(start+reserveLedgerBatch, len(hosts))
		chunk := hosts[start:end]
		clauses := make([]string, len(chunk))
		params := make([]any, 0, len(chunk)*2)
		for index, host := range chunk {
			clauses[index] = "(user_id = ? AND relay_host_id = ?)"
			params = append(params, host.UserID, host.RelayHostID)
		}
		rows, err := w.database.Query(ctx,
			`SELECT user_id, relay_host_id, cell_id, assignment_epoch FROM relay_assignments
         WHERE `+strings.Join(clauses, " OR "), params)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			result[sqlText(row, "user_id")+"\x00"+sqlText(row, "relay_host_id")] = struct {
				CellID string
				Epoch  int64
			}{CellID: sqlText(row, "cell_id"), Epoch: sqlInt(row, "assignment_epoch")}
		}
	}
	return result, nil
}

func (w *ReserveLedgerWriter) logSummary() {
	w.mutex.Lock()
	now := w.now()
	if now-w.summaryAt < reserveLedgerSummaryMS {
		w.mutex.Unlock()
		return
	}
	w.summaryAt = now
	payload := map[string]any{
		"event":    "orca_relay_reserve_ledger_summary",
		"written":  w.written,
		"pending":  len(w.queue),
		"dropped":  w.dropped,
		"failures": w.failures,
	}
	w.written = 0
	w.dropped = 0
	log := w.input.Log
	w.mutex.Unlock()
	line, _ := json.Marshal(payload)
	if log != nil {
		log(string(line))
	} else {
		warnLine(string(line))
	}
}

// ReserveLedgerReconcileMS is the reconcile interval.
const ReserveLedgerReconcileMS int64 = 10 * 60_000
const reconcileSettleMS int64 = 30_000

// ReconcileSeat is one seat to reconcile.
type ReconcileSeat struct {
	UserID      string
	RelayHostID string
	CellID      string
	Epoch       int64
	JoinedAt    int64
}

// ReconcileReserveLedger mirrors reserve seats idempotently.
func ReconcileReserveLedger(ctx context.Context, input ReserveLedgerReconcileInput) (ReserveLedgerReconcileResult, error) {
	allSeats := input.Seats()
	seats := make([]ReconcileSeat, 0, len(allSeats))
	for _, seat := range allSeats {
		if input.Now-seat.JoinedAt >= reconcileSettleMS {
			seats = append(seats, seat)
		}
	}
	hosts := make([]AssignmentIdentity, len(seats))
	for index, seat := range seats {
		hosts[index] = AssignmentIdentity{UserID: seat.UserID, RelayHostID: seat.RelayHostID}
	}
	rows, err := input.Writer.ReadRows(ctx, hosts)
	if err != nil {
		return ReserveLedgerReconcileResult{}, err
	}
	var upserted, demoted int64
	for _, seat := range seats {
		row, present := rows[assignmentKey(seat.UserID, seat.RelayHostID)]
		behindRow := present && (row.Epoch > seat.Epoch || (row.Epoch == seat.Epoch && row.CellID != seat.CellID))
		if present && behindRow && input.Demote != nil {
			input.Demote(seat, row)
			demoted++
			continue
		}
		if present && row.Epoch >= seat.Epoch {
			continue
		}
		input.Writer.Enqueue(LedgerEntry{UserID: seat.UserID, RelayHostID: seat.RelayHostID, CellID: seat.CellID, Epoch: seat.Epoch})
		upserted++
	}
	return ReserveLedgerReconcileResult{Upserted: upserted, Demoted: demoted}, nil
}

// ReserveLedgerReconcileInput is the reconcile input.
type ReserveLedgerReconcileInput struct {
	Writer *ReserveLedgerWriter
	Seats  func() []ReconcileSeat
	Demote func(seat ReconcileSeat, row struct {
		CellID string
		Epoch  int64
	})
	Now int64
}

// ReserveLedgerReconcileResult is the reconcile result.
type ReserveLedgerReconcileResult struct {
	Upserted int64
	Demoted  int64
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}
