package assignment

// Port of cloud/apps/relay/src/assignment/reserve-placement/placement-load-band.ts
// and reserve-placement.ts.

import (
	"encoding/json"
	"math"
	"sort"

	mathrand "math/rand/v2"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	PlacementLoadBandShare     = 0.05
	PlacementIntakeWindowMS    = 60_000
	PlacementIntakeShare       = 0.4
	PlacementIntakeFloor       = 2
	PlacementLoadBandSummaryMS = 60_000

	ReserveMaxTries       = 3
	ReserveCellFreshMS    = 3_000
	ReserveDirectorShare  = 5
	ReservePaceMinSeconds = 1
	ReservePaceMaxSeconds = 10

	CellIntakeBurst  int64 = 20
	CellReserveTTLMS int64 = 30_000
)

// LoadBandCandidate is one candidate by load.
type LoadBandCandidate struct {
	CellID    string
	LoadRatio float64
}

type loadBandSummary struct {
	Picks         int64            `json:"picks"`
	BudgetSkips   int64            `json:"budgetSkips"`
	Fallbacks     int64            `json:"fallbacks"`
	BandSizeTotal int64            `json:"bandSizeTotal"`
	BandSizeMax   int64            `json:"bandSizeMax"`
	PicksByCell   map[string]int64 `json:"picksByCell"`
}

func emptyLoadBandSummary() loadBandSummary {
	return loadBandSummary{PicksByCell: make(map[string]int64)}
}

// PlacementLoadBand spreads near-minimum placements.
type PlacementLoadBand struct {
	random           func() float64
	log              func(string)
	intake           map[string][]int64
	summary          loadBandSummary
	summaryStartedAt *int64
}

// NewPlacementLoadBand constructs a band.
func NewPlacementLoadBand(random func() float64, log func(string)) *PlacementLoadBand {
	if random == nil {
		random = randFloat
	}
	if log == nil {
		log = func(line string) { warnLine(line) }
	}
	return &PlacementLoadBand{random: random, log: log, intake: make(map[string][]int64), summary: emptyLoadBandSummary()}
}

// Pick returns the chosen candidate.
func (b *PlacementLoadBand) Pick(sorted []LoadBandCandidate, now int64) (LoadBandCandidate, bool) {
	if len(sorted) == 0 {
		return LoadBandCandidate{}, false
	}
	least := sorted[0]
	recent := make(map[string]int64, len(sorted))
	var poolIntake int64
	for _, candidate := range sorted {
		count := b.recentIntake(candidate.CellID, now)
		recent[candidate.CellID] = count
		poolIntake += count
	}
	budget := math.Max(PlacementIntakeFloor, PlacementIntakeShare*float64(poolIntake))
	withinBudget := make([]LoadBandCandidate, 0, len(sorted))
	for _, candidate := range sorted {
		if float64(recent[candidate.CellID]) < budget {
			withinBudget = append(withinBudget, candidate)
		}
	}
	pool := withinBudget
	if len(pool) == 0 {
		pool = []LoadBandCandidate{least}
	}
	ceiling := pool[0].LoadRatio + PlacementLoadBandShare
	band := make([]LoadBandCandidate, 0, len(pool))
	for _, candidate := range pool {
		if candidate.LoadRatio <= ceiling {
			band = append(band, candidate)
		}
	}
	index := int(math.Min(float64(len(band)-1), math.Floor(b.random()*float64(len(band)))))
	picked := band[index]
	b.record(picked.CellID, now)
	b.observe(now, picked.CellID, len(withinBudget) < len(sorted), len(withinBudget) == 0, int64(len(band)))
	return picked, true
}

func (b *PlacementLoadBand) observe(now int64, cellID string, skipped, fallback bool, bandSize int64) {
	if b.summaryStartedAt == nil {
		b.summaryStartedAt = new(int64)
		*b.summaryStartedAt = now
	}
	b.summary.Picks++
	if skipped {
		b.summary.BudgetSkips++
	}
	if fallback {
		b.summary.Fallbacks++
	}
	b.summary.BandSizeTotal += bandSize
	if bandSize > b.summary.BandSizeMax {
		b.summary.BandSizeMax = bandSize
	}
	b.summary.PicksByCell[cellID]++
	if now-*b.summaryStartedAt < PlacementLoadBandSummaryMS {
		return
	}
	payload := map[string]any{
		"event":         "orca_relay_placement_load_band",
		"windowMs":      now - *b.summaryStartedAt,
		"picks":         b.summary.Picks,
		"budgetSkips":   b.summary.BudgetSkips,
		"fallbacks":     b.summary.Fallbacks,
		"bandSizeTotal": b.summary.BandSizeTotal,
		"bandSizeMax":   b.summary.BandSizeMax,
		"picksByCell":   b.summary.PicksByCell,
	}
	line, _ := json.Marshal(payload)
	b.log(string(line))
	b.summary = emptyLoadBandSummary()
	*b.summaryStartedAt = now
}

func (b *PlacementLoadBand) recentIntake(cellID string, now int64) int64 {
	times := b.intake[cellID]
	if times == nil {
		return 0
	}
	cutoff := now - PlacementIntakeWindowMS
	expired := 0
	for expired < len(times) && times[expired] <= cutoff {
		expired++
	}
	if expired > 0 {
		times = times[expired:]
	}
	if len(times) == 0 {
		delete(b.intake, cellID)
	} else {
		b.intake[cellID] = times
	}
	return int64(len(times))
}

func (b *PlacementLoadBand) record(cellID string, now int64) {
	b.intake[cellID] = append(b.intake[cellID], now)
}

// PlacementCell is one director's view of a cell.
type PlacementCell struct {
	CellID       string
	Region       relaycontract.RelayRegion
	Reserve      bool
	General      bool
	Draining     bool
	PolledAt     *int64
	Seats        int64
	Bookings     int64
	Ceiling      *int64
	IntakePerSec float64
	IntakeTokens float64
}

// ReserveAttempt is a reserve outcome.
type ReserveAttempt struct {
	Outcome string
	Epoch   *int64
}

// PlacementResult is a placement flow result.
type PlacementResult struct {
	Kind              string // placed | database | pace
	CellID            string
	Epoch             int64
	Calls             int
	RetryAfterSeconds int64
}

type reserveEstimate struct {
	tokens      float64
	refilledAt  int64
	ownBookings []int64
}

// ReservePlacer does power-of-two placement over reserve cells.
type ReservePlacer struct {
	now       func() int64
	random    func() float64
	share     int64
	estimates map[string]*reserveEstimate
}

// NewReservePlacer constructs a placer.
func NewReservePlacer(now func() int64, random func() float64, share int64) *ReservePlacer {
	if now == nil {
		now = nowMillis
	}
	if random == nil {
		random = randFloat
	}
	if share == 0 {
		share = ReserveDirectorShare
	}
	return &ReservePlacer{now: now, random: random, share: share, estimates: make(map[string]*reserveEstimate)}
}

// IsCandidate reports whether the cell can be picked for region.
func (p *ReservePlacer) IsCandidate(cell PlacementCell, region relaycontract.RelayRegion, now int64) bool {
	return cell.Reserve && cell.Region == region && cell.General && !cell.Draining &&
		cell.Ceiling != nil && cell.PolledAt != nil && now-*cell.PolledAt <= ReserveCellFreshMS
}

// Load is seats + bookings + own bookings since polling.
func (p *ReservePlacer) Load(cell PlacementCell) int64 {
	return cell.Seats + cell.Bookings + p.ownBookingsSince(cell)
}

// Free is the cell's remaining ceiling.
func (p *ReservePlacer) Free(cell PlacementCell) int64 {
	if cell.Ceiling == nil {
		return 0
	}
	free := *cell.Ceiling - p.Load(cell)
	if free < 0 {
		return 0
	}
	return free
}

// HasSeat reports whether the cell has a free seat.
func (p *ReservePlacer) HasSeat(cell PlacementCell) bool {
	return cell.Ceiling != nil && p.Load(cell) < *cell.Ceiling
}

// HasBudget reports whether the director has an intake token.
func (p *ReservePlacer) HasBudget(cell PlacementCell, now int64) bool {
	return p.refill(cell, now).tokens >= 1
}

// Pick chooses a candidate, or nil.
func (p *ReservePlacer) Pick(cells []PlacementCell, region relaycontract.RelayRegion, tried map[string]bool) *PlacementCell {
	now := p.now()
	candidates := make([]PlacementCell, 0)
	for _, cell := range cells {
		if tried[cell.CellID] || !p.IsCandidate(cell, region, now) || !p.HasSeat(cell) || !p.HasBudget(cell, now) {
			continue
		}
		candidates = append(candidates, cell)
	}
	if len(candidates) == 0 {
		return nil
	}
	first := candidates[int(math.Floor(p.random()*float64(len(candidates))))]
	if len(candidates) == 1 {
		return &first
	}
	second := candidates[int(math.Floor(p.random()*float64(len(candidates)-1)))]
	if second.CellID == first.CellID {
		second = candidates[len(candidates)-1]
	}
	ratio := func(cell PlacementCell) float64 {
		return float64(p.Load(cell)) / float64(*cell.Ceiling)
	}
	if ratio(second) < ratio(first) {
		return &second
	}
	return &first
}

// Place attempts up to RESERVE_MAX_TRIES bookings.
func (p *ReservePlacer) Place(cells []PlacementCell, region relaycontract.RelayRegion, epoch int64, reserve func(cellID string, epoch int64) (ReserveAttempt, error), regionFull bool) (PlacementResult, error) {
	tried := make(map[string]bool)
	refused := make(map[string]bool)
	calls := 0
	currentEpoch := epoch
	for calls < ReserveMaxTries {
		cell := p.Pick(cells, region, tried)
		if cell == nil {
			break
		}
		tried[cell.CellID] = true
		countedAt := p.countBooking(*cell)
		calls++
		answer, err := reserve(cell.CellID, currentEpoch)
		if err != nil {
			return PlacementResult{}, err
		}
		if answer.Outcome == "ok" {
			return PlacementResult{Kind: "placed", CellID: cell.CellID, Epoch: currentEpoch, Calls: calls}, nil
		}
		p.uncountBooking(*cell, countedAt)
		if answer.Outcome == "intake" {
			p.drain(*cell)
		} else {
			refused[cell.CellID] = true
		}
		if answer.Outcome == "seated-newer" && answer.Epoch != nil {
			currentEpoch = maxInt64(currentEpoch, *answer.Epoch+1)
		}
	}
	return p.Fallback(cells, region, calls, regionFull, refused), nil
}

// Fallback chooses database or pace after attempts.
func (p *ReservePlacer) Fallback(cells []PlacementCell, region relaycontract.RelayRegion, calls int, regionFull bool, refused map[string]bool) PlacementResult {
	now := p.now()
	databaseCells := !regionFull
	if databaseCells {
		databaseCells = false
		for _, cell := range cells {
			if !cell.Reserve && cell.Region == region && cell.General && !cell.Draining {
				databaseCells = true
				break
			}
		}
	}
	if databaseCells {
		return PlacementResult{Kind: "database", Calls: calls}
	}
	var refillMs *float64
	for _, cell := range cells {
		if refused[cell.CellID] {
			continue
		}
		if !p.IsCandidate(cell, region, now) || !p.HasSeat(cell) {
			continue
		}
		estimate := p.refill(cell, now)
		rate := p.ratePerSec(cell)
		if rate <= 0 {
			continue
		}
		waitMs := (math.Max(0, 1-estimate.tokens) / rate) * 1_000
		if refillMs == nil || waitMs < *refillMs {
			refillMs = &waitMs
		}
	}
	if refillMs == nil {
		return PlacementResult{Kind: "database", Calls: calls}
	}
	seconds := int64(math.Ceil(*refillMs / 1_000))
	seconds = minInt64(ReservePaceMaxSeconds, maxInt64(ReservePaceMinSeconds, seconds))
	return PlacementResult{Kind: "pace", RetryAfterSeconds: seconds, Calls: calls}
}

// ReservePoolShare returns the reserve share of free seats.
func (p *ReservePlacer) ReservePoolShare(cells []PlacementCell, region relaycontract.RelayRegion) float64 {
	now := p.now()
	var reserveFree, databaseFree int64
	for _, cell := range cells {
		if cell.Region != region || !cell.General || cell.Draining {
			continue
		}
		if cell.Reserve {
			if p.IsCandidate(cell, region, now) {
				reserveFree += p.Free(cell)
			}
			continue
		}
		if cell.Ceiling == nil {
			return 0
		}
		free := *cell.Ceiling - cell.Seats
		if free < 0 {
			free = 0
		}
		databaseFree += free
	}
	total := reserveFree + databaseFree
	if total == 0 {
		return 0
	}
	return float64(reserveFree) / float64(total)
}

func (p *ReservePlacer) ratePerSec(cell PlacementCell) float64 {
	return cell.IntakePerSec / float64(p.share)
}

func (p *ReservePlacer) burst() float64 {
	return math.Max(1, float64(CellIntakeBurst)/float64(p.share))
}

func (p *ReservePlacer) refill(cell PlacementCell, now int64) *reserveEstimate {
	estimate := p.estimates[cell.CellID]
	if estimate == nil {
		estimate = &reserveEstimate{tokens: 0, refilledAt: now}
		p.estimates[cell.CellID] = estimate
	}
	elapsed := math.Max(0, float64(now-estimate.refilledAt)) / 1_000
	estimate.tokens = math.Min(p.burst(), estimate.tokens+elapsed*p.ratePerSec(cell))
	estimate.refilledAt = now
	return estimate
}

func (p *ReservePlacer) ownBookingsSince(cell PlacementCell) int64 {
	estimate := p.estimates[cell.CellID]
	if estimate == nil {
		return 0
	}
	now := p.now()
	since := int64(math.MinInt64)
	if cell.PolledAt != nil {
		since = *cell.PolledAt
	}
	var count int64
	for _, at := range estimate.ownBookings {
		if at >= since && at > now-CellReserveTTLMS {
			count++
		}
	}
	return count
}

func (p *ReservePlacer) countBooking(cell PlacementCell) int64 {
	estimate := p.refill(cell, p.now())
	estimate.tokens = math.Max(0, estimate.tokens-1)
	at := p.now()
	estimate.ownBookings = append(estimate.ownBookings, at)
	if len(estimate.ownBookings) > 1_000 {
		estimate.ownBookings = estimate.ownBookings[1:]
	}
	return at
}

func (p *ReservePlacer) uncountBooking(cell PlacementCell, at int64) {
	estimate := p.refill(cell, p.now())
	for index := len(estimate.ownBookings) - 1; index >= 0; index-- {
		if estimate.ownBookings[index] == at {
			estimate.ownBookings = append(estimate.ownBookings[:index], estimate.ownBookings[index+1:]...)
			break
		}
	}
	estimate.tokens = math.Min(p.burst(), estimate.tokens+1)
}

func (p *ReservePlacer) drain(cell PlacementCell) {
	p.refill(cell, p.now()).tokens = 0
}

// MintEpoch returns one above the highest known epoch.
func MintEpoch(knownEpochs []int64) int64 {
	var highest int64
	for _, epoch := range knownEpochs {
		if epoch > highest {
			highest = epoch
		}
	}
	return highest + 1
}

func randFloat() float64 { return mathrand.Float64() }

var _ = sort.Strings
