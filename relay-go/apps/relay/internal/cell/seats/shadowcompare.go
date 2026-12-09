package seats

// Port of cloud/apps/relay/src/cell/seats/shadow-directory-compare.ts.

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// ShadowCompareRoute is sticky-verify or resolve.
type ShadowCompareRoute string

const (
	ShadowCompareStickyVerify ShadowCompareRoute = "sticky-verify"
	ShadowCompareResolve      ShadowCompareRoute = "resolve"
)

// ShadowCompareClass is one comparison class.
type ShadowCompareClass string

const (
	ShadowAgree                ShadowCompareClass = "agree"
	ShadowAgreeAbsent          ShadowCompareClass = "agree-absent"
	ShadowMapIncomplete        ShadowCompareClass = "map-incomplete"
	ShadowCellNoFeed           ShadowCompareClass = "cell-no-feed"
	ShadowCellUnpolled         ShadowCompareClass = "cell-unpolled"
	ShadowDBOnlyLeft           ShadowCompareClass = "db-only-left"
	ShadowDBOnlyUnseen         ShadowCompareClass = "db-only-unseen"
	ShadowCellMismatch         ShadowCompareClass = "cell-mismatch"
	ShadowEpochMismatch        ShadowCompareClass = "epoch-mismatch"
	ShadowDuplicateSeat        ShadowCompareClass = "duplicate-seat"
	ShadowSupersededUnknownAge ShadowCompareClass = "superseded-unknown-age"
	ShadowMapOnly              ShadowCompareClass = "map-only"
	ShadowMapOnlyCellUnlive    ShadowCompareClass = "map-only-cell-unlive"
	ShadowCellUnlivePending    ShadowCompareClass = "cell-unlive-pending"
)

// ShadowCompareVerdict is one classification.
type ShadowCompareVerdict struct {
	Class     ShadowCompareClass
	Explained bool
}

// ShadowCompareDatabaseAnswer is the database's answer.
type ShadowCompareDatabaseAnswer struct {
	CellID          string
	AssignmentEpoch int64
}

const (
	SHADOW_COMPARE_FLUSH_MS int64 = 60_000
	// SHADOW_COMPARE_LAG_BOUND_MS: one poll/timeout/reconnect (~6s p95); cap
	// explanations so lost leaves cannot look like lag forever.
	SHADOW_COMPARE_LAG_BOUND_MS int64 = 10_000
	// SHADOW_COMPARE_SAMPLES_PER_CLASS: per class per flush window, so a
	// systemic fault cannot flood the log.
	SHADOW_COMPARE_SAMPLES_PER_CLASS = 10
)

// SHADOW_COMPARE_SUPERSEDED_CLOSE_MS: half-open superseded controls linger
// through silence timeout + ping interval + map polling lag.
var SHADOW_COMPARE_SUPERSEDED_CLOSE_MS = relaycontract.RELAY_PROTOCOL_LIMITS.ControlSilenceTimeoutMs +
	relaycontract.RELAY_PROTOCOL_LIMITS.ControlPingIntervalMs +
	SHADOW_COMPARE_LAG_BOUND_MS

// ClassifyShadowSeat classifies one comparison. Classification must not record
// sightings; a new-epoch guess explains mismatch for only one lag bound.
func ClassifyShadowSeat(
	directory *ShadowSeatDirectory,
	userID, relayHostID string,
	answer *ShadowCompareDatabaseAnswer,
	now int64,
	startedAt int64,
) ShadowCompareVerdict {
	movedAt := now
	if answer != nil {
		if firstSeen := directory.DatabaseEpochFirstSeen(userID, relayHostID, answer.AssignmentEpoch); firstSeen != nil {
			movedAt = *firstSeen
		}
	}
	if !directory.IsComplete() {
		return ShadowCompareVerdict{Class: ShadowMapIncomplete, Explained: true}
	}
	seats := directory.SeatsOf(userID, relayHostID)
	if answer == nil {
		if len(seats) == 0 {
			return ShadowCompareVerdict{Class: ShadowAgreeAbsent, Explained: true}
		}
		unlive := false
		unknown := false
		for _, seat := range seats {
			switch directory.CellLiveness(seat.CellID, now) {
			case "unlive":
				unlive = true
			case "unknown":
				unknown = true
			}
		}
		if unlive {
			return ShadowCompareVerdict{Class: ShadowMapOnlyCellUnlive, Explained: true}
		}
		if unknown {
			return ShadowCompareVerdict{Class: ShadowCellUnlivePending, Explained: true}
		}
		return ShadowCompareVerdict{Class: ShadowMapOnly, Explained: false}
	}
	answerState := directory.CellState(answer.CellID)
	if answerState != nil && answerState.Status == SeatFeedCellNoFeed {
		return ShadowCompareVerdict{Class: ShadowCellNoFeed, Explained: true}
	}
	if answerState == nil || answerState.Status != SeatFeedCellLive {
		return ShadowCompareVerdict{Class: ShadowCellUnpolled, Explained: true}
	}
	if len(seats) > 1 {
		// Inside a drain or rehome grace the old seat is drain-only until it
		// closes.
		drainOnly := false
		for _, seat := range seats {
			if seat.State == "drain-only" {
				drainOnly = true
			}
		}
		if drainOnly {
			return ShadowCompareVerdict{Class: ShadowDuplicateSeat, Explained: true}
		}
		var current *ShadowSeat
		for _, seat := range seats {
			if seat.CellID == answer.CellID && seat.Epoch == answer.AssignmentEpoch {
				current = seat
				break
			}
		}
		supersededShape := current != nil && now-current.JoinedAt <= SHADOW_COMPARE_SUPERSEDED_CLOSE_MS
		if supersededShape {
			for _, seat := range seats {
				if seat != current && seat.Epoch >= current.Epoch {
					supersededShape = false
					break
				}
			}
		}
		if !supersededShape {
			return ShadowCompareVerdict{Class: ShadowDuplicateSeat, Explained: false}
		}
		known := directory.DatabaseEpochOf(userID, relayHostID)
		if known == nil {
			starting := now-startedAt <= SHADOW_COMPARE_SUPERSEDED_CLOSE_MS
			if starting {
				return ShadowCompareVerdict{Class: ShadowSupersededUnknownAge, Explained: false}
			}
			return ShadowCompareVerdict{Class: ShadowDuplicateSeat, Explained: false}
		}
		supersededAt := movedSince(*known, answer, now)
		superseded := supersededAt != nil && now-*supersededAt <= SHADOW_COMPARE_SUPERSEDED_CLOSE_MS
		return ShadowCompareVerdict{Class: ShadowDuplicateSeat, Explained: superseded}
	}
	var seat *ShadowSeat
	if len(seats) > 0 {
		seat = seats[0]
	}
	if seat == nil {
		left := false
		for _, entry := range directory.RecentlyLeftOf(userID, relayHostID, now) {
			if entry.CellID == answer.CellID {
				left = true
				break
			}
		}
		if left {
			return ShadowCompareVerdict{Class: ShadowDBOnlyLeft, Explained: true}
		}
		return ShadowCompareVerdict{Class: ShadowDBOnlyUnseen, Explained: true}
	}
	// No database grant time: date moves by this director's first sighting of
	// the newer epoch.
	mapBehind := answer.AssignmentEpoch > seat.Epoch && now-movedAt <= SHADOW_COMPARE_LAG_BOUND_MS
	if seat.CellID != answer.CellID {
		if state := directory.CellState(seat.CellID); state != nil && state.Status == SeatFeedCellNoFeed {
			return ShadowCompareVerdict{Class: ShadowCellNoFeed, Explained: true}
		}
		// A stale seat cell is a coverage gap, kept visible rather than explained
		// away.
		var seatPolledAt int64
		if state := directory.CellState(seat.CellID); state != nil && state.LastLiveAt != nil {
			seatPolledAt = *state.LastLiveAt
		}
		if now-seatPolledAt > SHADOW_COMPARE_LAG_BOUND_MS {
			return ShadowCompareVerdict{Class: ShadowCellUnpolled, Explained: true}
		}
		return ShadowCompareVerdict{Class: ShadowCellMismatch, Explained: mapBehind}
	}
	if seat.Epoch != answer.AssignmentEpoch {
		return ShadowCompareVerdict{Class: ShadowEpochMismatch, Explained: mapBehind}
	}
	return ShadowCompareVerdict{Class: ShadowAgree, Explained: true}
}

// Date moves from prior sightings; regressed epochs are unknown, not new.
func movedSince(known DatabaseEpoch, answer *ShadowCompareDatabaseAnswer, now int64) *int64 {
	if known.Epoch > answer.AssignmentEpoch {
		return nil
	}
	// A lower recorded epoch: the move is this sighting.
	if known.Epoch < answer.AssignmentEpoch {
		return &now
	}
	value := known.FirstSeenAt
	return &value
}

// Count DB cell and, for unexplained mismatch/duplicate, every seated cell so
// stale feeds show locally; no row/seats means no cells.
func comparedCells(directory *ShadowSeatDirectory, userID, relayHostID string, answer *ShadowCompareDatabaseAnswer, verdict ShadowCompareVerdict) map[string]struct{} {
	seats := directory.SeatsOf(userID, relayHostID)
	if answer == nil {
		result := make(map[string]struct{}, len(seats))
		for _, seat := range seats {
			result[seat.CellID] = struct{}{}
		}
		return result
	}
	cells := map[string]struct{}{answer.CellID: {}}
	if !verdict.Explained {
		switch verdict.Class {
		case ShadowCellMismatch, ShadowDuplicateSeat, ShadowSupersededUnknownAge:
			for _, seat := range seats {
				cells[seat.CellID] = struct{}{}
			}
		}
	}
	return cells
}

type shadowCompareCount struct {
	count       int64
	countByCell map[string]int64
}

// ShadowDirectoryCompare counts and samples comparisons.
type ShadowDirectoryCompare struct {
	directory       *ShadowSeatDirectory
	now             func() int64
	log             func(line string)
	counts          map[string]*shadowCompareCount
	samples         map[ShadowCompareClass]int64
	windowStartedAt int64
	startedAt       int64
}

// NewShadowDirectoryCompare constructs the compare reporter.
func NewShadowDirectoryCompare(directory *ShadowSeatDirectory, now func() int64, log func(line string)) *ShadowDirectoryCompare {
	if now == nil {
		now = func() int64 { return 0 }
	}
	if log == nil {
		log = func(line string) {}
	}
	startedAt := now()
	return &ShadowDirectoryCompare{
		directory:       directory,
		now:             now,
		log:             log,
		counts:          make(map[string]*shadowCompareCount),
		samples:         make(map[ShadowCompareClass]int64),
		windowStartedAt: startedAt,
		startedAt:       startedAt,
	}
}

// Compare classifies and counts one answer.
func (c *ShadowDirectoryCompare) Compare(route ShadowCompareRoute, userID, relayHostID string, answer *ShadowCompareDatabaseAnswer) ShadowCompareVerdict {
	now := c.now()
	// Classify first, so it can tell a first-ever sighting from one seen before.
	verdict := ClassifyShadowSeat(c.directory, userID, relayHostID, answer, now, c.startedAt)
	// Every answer, so a move's age counts from its first sighting on either
	// route.
	if answer != nil {
		c.directory.ObserveDatabaseEpoch(userID, relayHostID, answer.AssignmentEpoch, now)
	}
	key := string(route) + "\x00" + string(verdict.Class) + "\x00" + strconv.FormatBool(verdict.Explained)
	entry := c.counts[key]
	if entry == nil {
		entry = &shadowCompareCount{countByCell: make(map[string]int64)}
		c.counts[key] = entry
	}
	entry.count++
	for cellID := range comparedCells(c.directory, userID, relayHostID, answer, verdict) {
		entry.countByCell[cellID]++
	}
	if !verdict.Explained {
		c.sample(route, userID, relayHostID, answer, verdict, now)
	}
	if now-c.windowStartedAt >= SHADOW_COMPARE_FLUSH_MS {
		c.Flush()
	}
	return verdict
}

// Flush logs per route/class counts and resets the window.
func (c *ShadowDirectoryCompare) Flush() {
	now := c.now()
	for key, entry := range c.counts {
		parts := splitNUL(key)
		explained := parts[2] == "true"
		logJSON(c.log, map[string]any{
			"event":       "orca_relay_shadow_compare",
			"route":       parts[0],
			"class":       parts[1],
			"explained":   explained,
			"count":       entry.count,
			"windowMs":    now - c.windowStartedAt,
			"countByCell": entry.countByCell,
		})
	}
	c.counts = make(map[string]*shadowCompareCount)
	c.samples = make(map[ShadowCompareClass]int64)
	c.windowStartedAt = now
}

func (c *ShadowDirectoryCompare) sample(route ShadowCompareRoute, userID, relayHostID string, answer *ShadowCompareDatabaseAnswer, verdict ShadowCompareVerdict, now int64) {
	taken := c.samples[verdict.Class]
	if taken >= SHADOW_COMPARE_SAMPLES_PER_CLASS {
		return
	}
	c.samples[verdict.Class] = taken + 1
	seats := c.directory.SeatsOf(userID, relayHostID)
	seatSamples := make([]map[string]any, 0, len(seats))
	for _, seat := range seats {
		seatSamples = append(seatSamples, map[string]any{
			"cellId":        seat.CellID,
			"epoch":         seat.Epoch,
			"state":         seat.State,
			"ageMs":         now - seat.JoinedAt,
			"observedAgeMs": now - seat.ObservedAt,
		})
	}
	var db any
	if answer != nil {
		db = map[string]any{"cellId": answer.CellID, "assignmentEpoch": answer.AssignmentEpoch}
	}
	logJSON(c.log, map[string]any{
		"event": "orca_relay_shadow_compare_unexplained",
		"route": route,
		"class": verdict.Class,
		"host":  RelayHostLogDigest(relayHostID),
		"db":    db,
		"seats": seatSamples,
	})
}

// RelayHostLogDigest correlates per-host 503s without logging raw host IDs.
func RelayHostLogDigest(relayHostID string) string {
	digest := sha256.Sum256([]byte(relayHostID))
	return hex.EncodeToString(digest[:])[:12]
}

func splitNUL(value string) [3]string {
	var result [3]string
	index := 0
	start := 0
	for position := 0; position <= len(value) && index < 3; position++ {
		if position == len(value) || value[position] == 0 {
			if index < 3 {
				result[index] = value[start:position]
				index++
			}
			start = position + 1
		}
	}
	return result
}
