package reservations

// Port of cloud/apps/relay/src/cell/reservations/cell-reserve-client.ts.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const (
	// CELL_RESERVE_FLUSH_MS batches bookings per cell for 5ms/64 items;
	// unreadable replies mark the whole batch unreachable for one of the
	// request's three tries.
	CELL_RESERVE_FLUSH_MS   = 5
	CELL_RESERVE_TIMEOUT_MS = 1_000
)

// ReserveTarget names a cell.
type ReserveTarget struct {
	CellID  string
	CellURL string
}

// ReserveAttempt is one booking attempt outcome, including unreachable.
type ReserveAttempt struct {
	Outcome string
	Epoch   *int64
}

type pendingReserve struct {
	item    ReserveItem
	resolve chan ReserveAttempt
}

type reserveBatch struct {
	target ReserveTarget
	dryRun bool
	items  []*pendingReserve
}

// CellReserveClient batches bookings per cell.
type CellReserveClient struct {
	directorID    string
	identityToken func(context.Context) (string, error)
	httpClient    *http.Client
	flushMs       int64
	timeoutMs     int64

	mu      sync.Mutex
	batches map[string]*reserveBatch
}

// CellReserveClientInput configures the client.
type CellReserveClientInput struct {
	DirectorID    string
	IdentityToken func(context.Context) (string, error)
	HTTPClient    *http.Client
	FlushMs       int64
	TimeoutMs     int64
}

// NewCellReserveClient constructs a client.
func NewCellReserveClient(input CellReserveClientInput) *CellReserveClient {
	flushMs := input.FlushMs
	if flushMs == 0 {
		flushMs = CELL_RESERVE_FLUSH_MS
	}
	timeoutMs := input.TimeoutMs
	if timeoutMs == 0 {
		timeoutMs = CELL_RESERVE_TIMEOUT_MS
	}
	client := input.HTTPClient
	if client == nil {
		client = &http.Client{}
	}
	return &CellReserveClient{
		directorID:    input.DirectorID,
		identityToken: input.IdentityToken,
		httpClient:    client,
		flushMs:       flushMs,
		timeoutMs:     timeoutMs,
		batches:       make(map[string]*reserveBatch),
	}
}

// Reserve adds an item to the cell's batch and waits for its answer.
func (c *CellReserveClient) Reserve(ctx context.Context, target ReserveTarget, item ReserveItem, dryRun bool) ReserveAttempt {
	key := target.CellID + "\x00"
	if dryRun {
		key += "dry"
	} else {
		key += "book"
	}
	pending := &pendingReserve{item: item, resolve: make(chan ReserveAttempt, 1)}
	c.mu.Lock()
	batch := c.batches[key]
	if batch == nil {
		batch = &reserveBatch{target: target, dryRun: dryRun}
		c.batches[key] = batch
		time.AfterFunc(time.Duration(c.flushMs)*time.Millisecond, func() { c.flush(key) })
	}
	batch.items = append(batch.items, pending)
	if len(batch.items) >= CELL_RESERVE_MAX_ITEMS {
		c.flushLocked(key)
	}
	c.mu.Unlock()
	select {
	case attempt := <-pending.resolve:
		return attempt
	case <-ctx.Done():
		return ReserveAttempt{Outcome: "unreachable"}
	}
}

// Demote asks the cell to drop one seat. The cell treats repeats as one. An
// empty string means no answer the director can read; the next poll retries.
func (c *CellReserveClient) Demote(ctx context.Context, target ReserveTarget, request DemoteRequest) string {
	response, err := c.post(ctx, target, CELL_DEMOTE_PATH, request)
	if err != nil {
		return ""
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ""
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return ""
	}
	outcome, err := ParseDemoteResponse(body)
	if err != nil {
		return ""
	}
	return outcome
}

func (c *CellReserveClient) flush(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.flushLocked(key)
}

func (c *CellReserveClient) flushLocked(key string) {
	batch := c.batches[key]
	if batch == nil {
		return
	}
	delete(c.batches, key)
	go c.send(batch.target, batch.dryRun, batch.items)
}

func (c *CellReserveClient) send(target ReserveTarget, dryRun bool, items []*pendingReserve) {
	results := c.sendResults(target, dryRun, items)
	for index, pending := range items {
		var result *ReserveResult
		if index < len(results) {
			result = &results[index]
		}
		if result == nil {
			pending.resolve <- ReserveAttempt{Outcome: "unreachable"}
			continue
		}
		if result.Outcome == string(ReserveOutcomeSeatedNewer) && result.Epoch != nil {
			attempt := ReserveAttempt{Outcome: result.Outcome, Epoch: result.Epoch}
			pending.resolve <- attempt
			continue
		}
		pending.resolve <- ReserveAttempt{Outcome: result.Outcome}
	}
}

func (c *CellReserveClient) sendResults(target ReserveTarget, dryRun bool, items []*pendingReserve) []ReserveResult {
	requestItems := make([]ReserveItem, 0, len(items))
	for _, pending := range items {
		requestItems = append(requestItems, pending.item)
	}
	body := map[string]any{
		"v":          1,
		"directorId": c.directorID,
		"items":      requestItems,
	}
	if dryRun {
		body["dryRun"] = true
	}
	response, err := c.post(context.Background(), target, CELL_RESERVE_PATH, body)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil
	}
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		return nil
	}
	parsed, err := ParseReserveResponse(raw)
	if err != nil || len(parsed.Results) != len(items) {
		return nil
	}
	return parsed.Results
}

func (c *CellReserveClient) post(ctx context.Context, target ReserveTarget, path string, body any) (*http.Response, error) {
	base, err := url.Parse(target.CellURL)
	if err != nil {
		return nil, err
	}
	reference, err := url.Parse(path)
	if err != nil {
		return nil, err
	}
	requestURL := base.ResolveReference(reference)
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, time.Duration(c.timeoutMs)*time.Millisecond)
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, requestURL.String(), bytes.NewReader(encoded))
	if err != nil {
		cancel()
		return nil, err
	}
	token := ""
	if c.identityToken != nil {
		token, err = c.identityToken(ctx)
		if err != nil {
			cancel()
			return nil, err
		}
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := c.httpClient.Do(request)
	if err != nil {
		cancel()
		return nil, err
	}
	// The body is consumed before the timer would fire in practice; tie the
	// cancel to response close so the deadline cannot leak past the caller.
	response.Body = &cancelReadCloser{ReadCloser: response.Body, cancel: cancel}
	return response, nil
}

type cancelReadCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
	once   sync.Once
}

func (c *cancelReadCloser) Close() error {
	err := c.ReadCloser.Close()
	c.once.Do(c.cancel)
	return err
}
