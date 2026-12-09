package database

import (
	"context"
	"sync"
)

// StickySlotSample is one sticky slot's statement accounting.
type StickySlotSample struct {
	QueueWaitMs float64
	// PoolWaitMs is waiting for a pooled connection, apart from the statements
	// run on one.
	PoolWaitMs              float64
	SQLMs                   float64
	Statements              int
	StatementMsByConnection map[int][]float64
}

// StickySlotStatementTotals is a closed sticky slot's totals.
type StickySlotStatementTotals struct {
	PoolWaitMs              float64
	SQLMs                   float64
	Statements              int
	StatementMsByConnection map[int][]float64
}

// StickySlotStatements counts PostgreSQL trips while a sticky slot is held,
// excluding work still running after release.
type StickySlotStatements struct {
	mu                      sync.Mutex
	closed                  bool
	poolWaitMs              float64
	sqlMs                   float64
	statements              int
	statementMsByConnection map[int][]float64
}

// NewStickySlotStatements builds an empty collector.
func NewStickySlotStatements() *StickySlotStatements {
	return &StickySlotStatements{statementMsByConnection: make(map[int][]float64)}
}

// NotePoolWait records time spent acquiring a pooled connection.
func (s *StickySlotStatements) NotePoolWait(durationMs float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.poolWaitMs += durationMs
	}
}

// NoteStatement records one statement trip.
func (s *StickySlotStatements) NoteStatement(durationMs float64, connectionID int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.statements++
	s.sqlMs += durationMs
	s.statementMsByConnection[connectionID] = append(s.statementMsByConnection[connectionID], durationMs)
}

// Close freezes the collector and returns its totals.
func (s *StickySlotStatements) Close() StickySlotStatementTotals {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return StickySlotStatementTotals{
		PoolWaitMs:              s.poolWaitMs,
		SQLMs:                   s.sqlMs,
		Statements:              s.statements,
		StatementMsByConnection: s.statementMsByConnection,
	}
}

type stickySlotContextKey struct{}

// RunInStickySlot makes statements the active collector for work.
func RunInStickySlot(ctx context.Context, statements *StickySlotStatements, work func(context.Context) error) error {
	return work(context.WithValue(ctx, stickySlotContextKey{}, statements))
}

// NoteStickySlotPoolWait records a pool wait on the active collector.
func NoteStickySlotPoolWait(ctx context.Context, durationMs float64) {
	if statements, ok := ctx.Value(stickySlotContextKey{}).(*StickySlotStatements); ok {
		statements.NotePoolWait(durationMs)
	}
}

// NoteStickySlotStatement records a statement trip on the active collector.
func NoteStickySlotStatement(ctx context.Context, durationMs float64, connectionID int) {
	if statements, ok := ctx.Value(stickySlotContextKey{}).(*StickySlotStatements); ok {
		statements.NoteStatement(durationMs, connectionID)
	}
}
