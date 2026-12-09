package seats

// Port of startShadowSeatPoller from
// cloud/apps/relay/src/cell/seats/shadow-seat-directory.ts.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/identity"
)

// ShadowSeatFeedSelection mirrors config.shadowSeatFeedCells.
type ShadowSeatFeedSelection struct {
	All   bool
	Cells []string
}

// ShadowSeatPollerConfig is the config subset the poller reads.
type ShadowSeatPollerConfig struct {
	Role                string
	RehomeAudience      string
	ShadowSeatFeedCells *ShadowSeatFeedSelection
}

// ShadowSeatPollerOptions configures the poller.
type ShadowSeatPollerOptions struct {
	ListCells     func(ctx context.Context) ([]SeatFeedCell, error)
	HTTPClient    *http.Client
	IdentityToken func(ctx context.Context, audience string) (string, error)
	Now           func() int64
	PollMs        int64
	Log           func(line string)
	// Reserver is true while this director places on reserve cells.
	Reserver func() bool
}

// ShadowSeatPoller mirrors one director's seat feed mirror.
type ShadowSeatPoller struct {
	Directory *ShadowSeatDirectory
	// Cells is the cell list as last read.
	Cells func() []SeatFeedCell
	// StartedAt is when the poller started, for the startup gate.
	StartedAt int64

	tick            func() error
	deadCellVerdict func(cellID string, now int64) *DeadCellVerdict
	stop            func()
}

// Tick runs one round.
func (p *ShadowSeatPoller) Tick() error { return p.tick() }

// DeadCellVerdict reports this director's polls to the cell unanswered long
// enough to count as death evidence; nil while answered.
func (p *ShadowSeatPoller) DeadCellVerdict(cellID string, now int64) *DeadCellVerdict {
	return p.deadCellVerdict(cellID, now)
}

// Stop stops the poller.
func (p *ShadowSeatPoller) Stop() { p.stop() }

// StartShadowSeatPoller returns nil unless this is a director with the rehome
// credential and at least one cell switched on.
func StartShadowSeatPoller(config ShadowSeatPollerConfig, options ShadowSeatPollerOptions) *ShadowSeatPoller {
	selection := config.ShadowSeatFeedCells
	if config.Role != "director" || config.RehomeAudience == "" || selection == nil ||
		(!selection.All && len(selection.Cells) == 0) {
		return nil
	}
	audience := config.RehomeAudience
	client := options.HTTPClient
	if client == nil {
		client = &http.Client{}
	}
	now := options.Now
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	log := options.Log
	if log == nil {
		log = func(line string) {}
	}
	mint := options.IdentityToken
	if mint == nil {
		mint = func(ctx context.Context, tokenAudience string) (string, error) {
			return identity.GoogleMetadataIdentityToken(ctx, tokenAudience, client)
		}
	}
	token := identity.ReusedIdentityToken(func(ctx context.Context) (string, error) {
		return mint(ctx, audience)
	}, now, identityTokenReuseMs)

	directory := NewShadowSeatDirectory()
	reachability := NewCellPollReachability()
	withheldLoggedAt := make(map[string]int64)
	startedAt := now()
	inFlight := make(map[string]struct{})
	var cells []SeatFeedCell
	var cellsReadAt *int64
	cellListInFlight := false
	cellListFailures := int64(0)
	cellListRetryAt := int64(0)
	lastSummaryAt := now()
	stopped := false
	var mu sync.Mutex
	var directoryMu sync.Mutex

	refreshCells := func() error {
		mu.Lock()
		if cellListInFlight {
			mu.Unlock()
			return nil
		}
		if cellsReadAt != nil && now()-*cellsReadAt < SHADOW_SEAT_CELL_LIST_REFRESH_MS {
			mu.Unlock()
			return nil
		}
		if now() < cellListRetryAt {
			mu.Unlock()
			return nil
		}
		cellListInFlight = true
		mu.Unlock()
		readAt := now()
		listed, err := options.ListCells(context.Background())
		mu.Lock()
		defer mu.Unlock()
		defer func() { cellListInFlight = false }()
		if err != nil {
			// Keep polling last list through DB outages; back off refreshes to
			// protect the three-connection pool.
			cellListFailures++
			backoffMs := SHADOW_SEAT_CELL_LIST_REFRESH_MS
			if cellListFailures <= 20 {
				candidate := int64(cellListRetryBaseMs) << (cellListFailures - 1)
				if candidate < SHADOW_SEAT_CELL_LIST_REFRESH_MS {
					backoffMs = candidate
				}
			}
			cellListRetryAt = now() + backoffMs
			reason := "unknown"
			if err.Error() != "" {
				reason = err.Error()
			}
			logJSON(log, map[string]any{
				"event":    "orca_relay_shadow_seat_cell_list_failed",
				"failures": cellListFailures,
				"reason":   reason,
			})
			return nil
		}
		if selection.All {
			cells = listed
		} else {
			wanted := make(map[string]struct{}, len(selection.Cells))
			for _, cellID := range selection.Cells {
				wanted[cellID] = struct{}{}
			}
			filtered := make([]SeatFeedCell, 0, len(listed))
			for _, cell := range listed {
				if _, present := wanted[cell.CellID]; present {
					filtered = append(filtered, cell)
				}
			}
			cells = filtered
		}
		cellIDs := make([]string, len(cells))
		required := make([]string, 0, len(cells))
		expires := make(map[string]int64)
		for index, cell := range cells {
			cellIDs[index] = cell.CellID
			if cell.RequiredForComplete {
				required = append(required, cell.CellID)
			}
			if cell.HeartbeatExpiresAt != nil {
				expires[cell.CellID] = *cell.HeartbeatExpiresAt
			}
		}
		directoryMu.Lock()
		directory.SetCells(cellIDs, required, &HeartbeatSnapshot{ReadAt: readAt, ExpiresAt: expires})
		directoryMu.Unlock()
		forget := make(map[string]struct{}, len(cellIDs))
		for _, cellID := range cellIDs {
			forget[cellID] = struct{}{}
		}
		reachability.Forget(forget)
		readNow := now()
		cellsReadAt = &readNow
		cellListFailures = 0
		return nil
	}

	fetchPage := func(cell SeatFeedCell) (bool, error) {
		base, err := url.Parse(cell.CellURL)
		if err != nil {
			return false, err
		}
		reference, _ := url.Parse("/v1/admin/cell-seats")
		requestURL := base.ResolveReference(reference)
		polledAt := now()
		directoryMu.Lock()
		since, hasSince := directory.Since(cell.CellID)
		directoryMu.Unlock()
		if hasSince {
			query := requestURL.Query()
			query.Set("since", since)
			requestURL.RawQuery = query.Encode()
		}
		// Placing on reserve cells: keeps each cell's dead-man from flipping it
		// back to db.
		if options.Reserver != nil && options.Reserver() {
			query := requestURL.Query()
			query.Set("reserver", "1")
			requestURL.RawQuery = query.Encode()
		}
		// Outside the request: a token this director cannot mint says nothing
		// about the cell.
		tokenValue, err := token(context.Background())
		if err != nil {
			return false, err
		}
		requestCtx, cancel := context.WithTimeout(context.Background(), time.Duration(SHADOW_SEAT_POLL_TIMEOUT_MS)*time.Millisecond)
		defer cancel()
		request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, requestURL.String(), nil)
		if err != nil {
			return false, err
		}
		request.Header.Set("Authorization", "Bearer "+tokenValue)
		response, err := client.Do(request)
		if err != nil {
			reachability.Unanswered(cell.CellID, now())
			return false, err
		}
		defer response.Body.Close()
		mu.Lock()
		stoppedNow := stopped
		mu.Unlock()
		if stoppedNow {
			return false, nil
		}
		if IsNoBackendStatus(int64(response.StatusCode)) {
			reachability.Unanswered(cell.CellID, now())
		} else {
			reachability.Answered(cell.CellID)
		}
		if response.StatusCode == http.StatusNotFound {
			directoryMu.Lock()
			directory.MarkNoFeed(cell.CellID, now(), cell.Incarnation)
			directoryMu.Unlock()
			return false, nil
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			directoryMu.Lock()
			directory.Fail(cell.CellID, "status_"+strconv.Itoa(response.StatusCode))
			directoryMu.Unlock()
			return false, nil
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			directoryMu.Lock()
			directory.Fail(cell.CellID, "malformed")
			directoryMu.Unlock()
			return false, nil
		}
		parsed, err := ParseSeatFeedResponse(body)
		if err != nil {
			directoryMu.Lock()
			directory.Fail(cell.CellID, "malformed")
			directoryMu.Unlock()
			return false, nil
		}
		directoryMu.Lock()
		directory.Apply(cell.CellID, *parsed, now(), polledAt)
		state := directory.CellState(cell.CellID)
		directoryMu.Unlock()
		return parsed.More && state != nil && state.Status == SeatFeedCellLive, nil
	}

	poll := func(cell SeatFeedCell) {
		mu.Lock()
		if _, present := inFlight[cell.CellID]; present {
			mu.Unlock()
			return
		}
		inFlight[cell.CellID] = struct{}{}
		mu.Unlock()
		defer func() {
			mu.Lock()
			delete(inFlight, cell.CellID)
			mu.Unlock()
		}()
		page := 1
		for {
			more, err := fetchPage(cell)
			if err != nil {
				reason := "unreachable"
				var netErr net.Error
				if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) ||
					strings.Contains(strings.ToLower(err.Error()), "timeout") {
					reason = "timeout"
				}
				directoryMu.Lock()
				directory.Fail(cell.CellID, reason)
				directoryMu.Unlock()
				return
			}
			if !more || page >= maxPagesPerPoll {
				return
			}
			page++
		}
	}

	round := func(awaitPolls bool) error {
		mu.Lock()
		if stopped {
			mu.Unlock()
			return nil
		}
		mu.Unlock()
		refresh := refreshCells()
		mu.Lock()
		needFirstList := cellsReadAt == nil
		roundCells := append([]SeatFeedCell{}, cells...)
		mu.Unlock()
		// Await only the first cell list; later slow refreshes must not skip a
		// poll round.
		if needFirstList {
			_ = refresh
		}
		var wait sync.WaitGroup
		for _, cell := range roundCells {
			wait.Add(1)
			go func(cell SeatFeedCell) {
				defer wait.Done()
				poll(cell)
			}(cell)
		}
		if awaitPolls {
			wait.Wait()
		}
		mu.Lock()
		summaryDue := now()-lastSummaryAt >= summaryIntervalMs
		if summaryDue {
			lastSummaryAt = now()
		}
		mu.Unlock()
		if summaryDue {
			directoryMu.Lock()
			summary := directory.Summary(now())
			directoryMu.Unlock()
			fields := map[string]any{"event": "orca_relay_shadow_seat_summary"}
			encoded, err := json.Marshal(summary)
			if err == nil {
				var extra map[string]any
				_ = json.Unmarshal(encoded, &extra)
				for key, value := range extra {
					fields[key] = value
				}
			}
			logJSON(log, fields)
		}
		return nil
	}

	pollMs := options.PollMs
	if pollMs == 0 {
		pollMs = SHADOW_SEAT_POLL_MS
	}
	ticker := time.NewTicker(time.Duration(pollMs) * time.Millisecond)
	stopCh := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if err := round(false); err != nil {
					logJSON(log, map[string]any{"event": "orca_relay_shadow_seat_round_failed", "reason": err.Error()})
				}
			}
		}
	}()

	poller := &ShadowSeatPoller{Directory: directory, StartedAt: startedAt}
	poller.Cells = func() []SeatFeedCell {
		mu.Lock()
		defer mu.Unlock()
		copied := make([]SeatFeedCell, len(cells))
		copy(copied, cells)
		return copied
	}
	poller.tick = func() error { return round(true) }
	poller.deadCellVerdict = func(cellID string, at int64) *DeadCellVerdict {
		mu.Lock()
		feedCells := make([]PolledCell, 0, len(cells))
		for _, cell := range cells {
			capacity := int64(1)
			if cell.CapacityRequests != nil {
				capacity = *cell.CapacityRequests
			}
			if capacity <= 0 {
				continue
			}
			if cell.CellID != cellID {
				directoryMu.Lock()
				state := directory.CellState(cell.CellID)
				directoryMu.Unlock()
				if state == nil || state.Status == SeatFeedCellNoFeed || state.LastLiveAt == nil {
					continue
				}
			}
			feedCells = append(feedCells, PolledCell{CellID: cell.CellID, Region: cell.Region})
		}
		mu.Unlock()
		verdict := reachability.Verdict(cellID, feedCells, at)
		// A withheld verdict strands that cell's hosts until an operator fences
		// it, so it alerts.
		if verdict != nil && verdict.Withheld != "" {
			mu.Lock()
			lastLogged := withheldLoggedAt[cellID]
			shouldLog := at-lastLogged >= withheldLogIntervalMs
			if shouldLog {
				withheldLoggedAt[cellID] = at
			}
			mu.Unlock()
			if !shouldLog {
				return verdict
			}
			logJSON(log, map[string]any{
				"event":         "orca_relay_dead_cell_verdict_withheld",
				"cellId":        cellID,
				"dead":          verdict.Dead,
				"withheld":      verdict.Withheld,
				"fleetFailing":  verdict.FleetFailing,
				"fleetPolled":   verdict.FleetPolled,
				"regionFailing": verdict.RegionFailing,
				"regionPolled":  verdict.RegionPolled,
			})
		}
		return verdict
	}
	poller.stop = func() {
		mu.Lock()
		stopped = true
		mu.Unlock()
		ticker.Stop()
		close(stopCh)
	}
	return poller
}

func logJSON(log func(line string), fields map[string]any) {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	log(string(encoded))
}
