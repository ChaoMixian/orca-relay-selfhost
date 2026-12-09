package credentials

// Port of cloud/apps/relay/src/credentials/resume-confirmed-audit-buffer.ts.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

// Batch audit writes off confirm's round trips; unflushed rows are lost on
// crash/shutdown because exit flushing would race pool closure.
const (
	ResumeAuditFlushMs       = 5_000
	ResumeAuditFlushRows     = 500
	ResumeAuditBufferMaxRows = 5_000
	// Drop aged rows rather than reinserting erased accounts' audit data after
	// an outage.
	ResumeAuditMaxAgeMs = 10 * 60 * 1000
)

// ResumeConfirmedAudit is one buffered resume-confirmed event.
type ResumeConfirmedAudit struct {
	UserID        string
	RelayHostID   string
	RelayDeviceID string
	Detail        ResumeConfirmedDetail
}

// ResumeConfirmedDetail is the audit detail of a memory resume confirm.
type ResumeConfirmedDetail struct {
	ReqID       string `json:"reqId"`
	BasisConnID string `json:"basisConnId"`
	Renewed     bool   `json:"renewed"`
}

// Keep event IDs fixed across unknown commit outcomes so ON CONFLICT prevents
// duplicate audit rows.
type bufferedAuditRow struct {
	ResumeConfirmedAudit
	id string
	at int64
}

// ResumeAuditDrops counts rows discarded since boot.
type ResumeAuditDrops struct {
	Overflow int64 `json:"overflow"`
	Aged     int64 `json:"aged"`
}

// ResumeConfirmedAuditBuffer buffers resume-confirmed audit rows.
type ResumeConfirmedAuditBuffer struct {
	database database.RelayDatabase
	now      func() int64
	warn     func(string)

	mu            sync.Mutex
	rows          []bufferedAuditRow
	flushing      chan struct{}
	timer         *time.Timer
	dropped       ResumeAuditDrops
	reportedDrops int64
	stopped       bool
}

// NewResumeConfirmedAuditBuffer builds a buffer; nil now/warn use defaults.
func NewResumeConfirmedAuditBuffer(db database.RelayDatabase, now func() int64, warn func(string)) *ResumeConfirmedAuditBuffer {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	if warn == nil {
		warn = func(line string) { _, _ = fmt.Fprintln(os.Stderr, line) }
	}
	return &ResumeConfirmedAuditBuffer{database: db, now: now, warn: warn}
}

// Add buffers one event.
func (b *ResumeConfirmedAuditBuffer) Add(event ResumeConfirmedAudit) {
	b.mu.Lock()
	b.rows = append(b.rows, bufferedAuditRow{ResumeConfirmedAudit: event, id: randomUUID(), at: b.now()})
	b.trimToCapLocked()
	if !b.stopped && b.timer == nil {
		b.timer = time.AfterFunc(time.Duration(ResumeAuditFlushMs)*time.Millisecond, b.onTimer)
	}
	shouldFlush := len(b.rows) == ResumeAuditFlushRows
	b.mu.Unlock()
	// Only on crossing the batch size: retries of a failing database wait for
	// the timer.
	if shouldFlush {
		go b.Flush(context.Background())
	}
}

func (b *ResumeConfirmedAuditBuffer) onTimer() {
	b.Flush(context.Background())
	b.mu.Lock()
	b.timer = nil
	if !b.stopped {
		b.timer = time.AfterFunc(time.Duration(ResumeAuditFlushMs)*time.Millisecond, b.onTimer)
	}
	b.mu.Unlock()
}

// Drops reports rows lost since boot: the watcher pages on any.
func (b *ResumeConfirmedAuditBuffer) Drops() ResumeAuditDrops {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dropped
}

// Pending reports buffered rows.
func (b *ResumeConfirmedAuditBuffer) Pending() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.rows)
}

// Flush writes one batch; one flush is in flight at a time.
func (b *ResumeConfirmedAuditBuffer) Flush(ctx context.Context) {
	b.mu.Lock()
	if b.flushing != nil {
		done := b.flushing
		b.mu.Unlock()
		<-done
		return
	}
	done := make(chan struct{})
	b.flushing = done
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.flushing = nil
		b.mu.Unlock()
		close(done)
	}()
	b.flushOnce(ctx)
}

// Stop halts the flush timer.
func (b *ResumeConfirmedAuditBuffer) Stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopped = true
	if b.timer != nil {
		b.timer.Stop()
	}
	b.timer = nil
}

// The oldest rows go first; rows back from a failed batch count toward the cap.
func (b *ResumeConfirmedAuditBuffer) trimToCapLocked() {
	excess := len(b.rows) - ResumeAuditBufferMaxRows
	if excess <= 0 {
		return
	}
	b.rows = append([]bufferedAuditRow(nil), b.rows[excess:]...)
	b.dropped.Overflow += int64(excess)
}

func (b *ResumeConfirmedAuditBuffer) flushOnce(ctx context.Context) {
	b.mu.Lock()
	aged := b.now() - ResumeAuditMaxAgeMs
	before := len(b.rows)
	kept := b.rows[:0]
	for _, row := range b.rows {
		if row.at > aged {
			kept = append(kept, row)
		}
	}
	b.rows = kept
	b.dropped.Aged += int64(before - len(b.rows))
	batchSize := min(len(b.rows), ResumeAuditFlushRows)
	batch := append([]bufferedAuditRow(nil), b.rows[:batchSize]...)
	b.rows = append([]bufferedAuditRow(nil), b.rows[batchSize:]...)
	b.mu.Unlock()

	if len(batch) > 0 {
		params := make([]any, 0, len(batch)*7)
		placeholders := make([]string, len(batch))
		for index, row := range batch {
			placeholders[index] = "(?, ?, ?, ?, ?, ?, ?)"
			params = append(params, row.id, row.at, "resume-confirmed", row.UserID,
				row.RelayHostID, row.RelayDeviceID, jsonString(row.Detail))
		}
		_, err := b.database.Query(ctx,
			`INSERT INTO relay_audit_events
           (id, at, type, user_id, relay_host_id, relay_device_id, detail_json)
           VALUES `+strings.Join(placeholders, ", ")+`
           ON CONFLICT (id) DO NOTHING`,
			params)
		if err != nil {
			b.mu.Lock()
			b.rows = append(batch, b.rows...)
			b.trimToCapLocked()
			b.mu.Unlock()
		}
	}

	b.mu.Lock()
	// At most one line per flush, carrying the totals since boot.
	total := b.dropped.Overflow + b.dropped.Aged
	var line string
	if total > b.reportedDrops {
		b.reportedDrops = total
		line = fmt.Sprintf(`{"event":"orca_relay_resume_audit_dropped","overflow":%d,"aged":%d}`,
			b.dropped.Overflow, b.dropped.Aged)
	}
	b.mu.Unlock()
	if line != "" {
		b.warn(line)
	}
}

func randomUUID() string {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		panic(err)
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(bytes[:])
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:32]
}
