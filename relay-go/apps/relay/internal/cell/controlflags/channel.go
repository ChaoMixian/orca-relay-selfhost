package controlflags

// Port of cloud/apps/relay/src/cell/control-flags/relay-control-flag-channel.ts.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	metadataRoot              = "http://metadata.google.internal/computeMetadata/v1"
	storageRoot               = "https://storage.googleapis.com/storage/v1"
	requestTimeoutMs          = 3_000
	maxObjectBytes            = 64 * 1024
	CONTROL_FLAG_POLL_MS      = 5_000
	accessTokenEarlyRefreshMs = 60_000
	metadataProjectIDPattern  = `^[a-z][a-z0-9-]{4,62}$`
)

var metadataProjectIDRegexp = regexp.MustCompile(metadataProjectIDPattern)

// AppliedControlFlags is one applied generation.
type AppliedControlFlags[Flags any] struct {
	Generation  int64    `json:"generation"`
	Flags       Flags    `json:"flags"`
	IgnoredKeys []string `json:"ignoredKeys,omitempty"`
}

// PollFailure is the reason a poll did not apply.
type PollFailure string

const (
	PollFailureMetadata  PollFailure = "metadata"
	PollFailureNotFound  PollFailure = "not-found"
	PollFailureHTTP      PollFailure = "http"
	PollFailureNetwork   PollFailure = "network"
	PollFailureMalformed PollFailure = "malformed"
	PollFailureVoid      PollFailure = "void"
)

// ControlFlagChannel is a running flag poller.
type ControlFlagChannel[Flags any] struct {
	objectName   string
	appliedEvent string
	parse        ParseFunc[Flags]
	onApplied    func(AppliedControlFlags[Flags])
	httpClient   *http.Client
	random       func() float64
	pollMs       int64

	mu                sync.Mutex
	applied           AppliedControlFlags[Flags]
	seenGeneration    int64
	projectID         string
	accessToken       *accessTokenValue
	lastLoggedFailure PollFailure
	timer             *time.Timer
	stopped           bool

	pollMu sync.Mutex
}

type accessTokenValue struct {
	value     string
	refreshAt int64
}

// ControlFlagChannelInput configures StartControlFlagChannel.
type ControlFlagChannelInput[Flags any] struct {
	ObjectName   string
	Defaults     Flags
	Parse        ParseFunc[Flags]
	AppliedEvent string
	// OnApplied is called once per applied generation, after it is logged; a
	// panic is logged, never retried.
	OnApplied  func(AppliedControlFlags[Flags])
	HTTPClient *http.Client
	Random     func() float64
	PollMs     int64
	AutoStart  *bool
}

// StartControlFlagChannel starts the metadata-derived control flag channel.
func StartControlFlagChannel[Flags any](input ControlFlagChannelInput[Flags]) *ControlFlagChannel[Flags] {
	client := input.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: time.Duration(requestTimeoutMs) * time.Millisecond}
	}
	random := input.Random
	if random == nil {
		random = rand.Float64
	}
	pollMs := input.PollMs
	if pollMs == 0 {
		pollMs = CONTROL_FLAG_POLL_MS
	}
	channel := &ControlFlagChannel[Flags]{
		objectName:   input.ObjectName,
		appliedEvent: input.AppliedEvent,
		parse:        input.Parse,
		onApplied:    input.OnApplied,
		httpClient:   client,
		random:       random,
		pollMs:       pollMs,
		applied:      AppliedControlFlags[Flags]{Generation: 0, Flags: input.Defaults},
	}
	autoStart := true
	if input.AutoStart != nil {
		autoStart = *input.AutoStart
	}
	if autoStart {
		go func() {
			_ = channel.Poll(context.Background())
			channel.schedule()
		}()
	}
	return channel
}

// Applied returns the applied flags. Generation 0 means no object has been read
// since boot.
func (c *ControlFlagChannel[Flags]) Applied() AppliedControlFlags[Flags] {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.applied
}

// Poll reads the object once. Concurrent callers share one read.
func (c *ControlFlagChannel[Flags]) Poll(ctx context.Context) error {
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	err := c.readOnce(ctx)
	c.mu.Lock()
	stoppe := c.stopped
	c.mu.Unlock()
	if stoppe {
		return nil
	}
	if err == nil {
		c.mu.Lock()
		c.lastLoggedFailure = ""
		c.mu.Unlock()
		return nil
	}
	failure := PollFailureNetwork
	var pollErr *controlFlagPollError
	if errors.As(err, &pollErr) {
		failure = pollErr.failure
	}
	c.mu.Lock()
	if failure == c.lastLoggedFailure {
		c.mu.Unlock()
		return nil
	}
	c.lastLoggedFailure = failure
	generation := c.applied.Generation
	c.mu.Unlock()
	logJSON(map[string]any{
		"event":      "orca_relay_control_flags_unreadable",
		"object":     c.objectName,
		"failure":    failure,
		"generation": generation,
	})
	return nil
}

// Stop stops future polls.
func (c *ControlFlagChannel[Flags]) Stop() {
	c.mu.Lock()
	c.stopped = true
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
}

func (c *ControlFlagChannel[Flags]) schedule() {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	// ±20% so a fleet that booted together does not read in lockstep.
	delay := int64(float64(c.pollMs) * (0.8 + c.random()*0.4))
	c.timer = time.AfterFunc(time.Duration(delay)*time.Millisecond, func() {
		go func() {
			_ = c.Poll(context.Background())
			c.schedule()
		}()
	})
	c.mu.Unlock()
}

func (c *ControlFlagChannel[Flags]) metadata(ctx context.Context, path string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataRoot+"/"+path, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Metadata-Flavor", "Google")
	return c.httpClient.Do(request)
}

func (c *ControlFlagChannel[Flags]) readProjectID(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.projectID != "" {
		value := c.projectID
		c.mu.Unlock()
		return value, nil
	}
	c.mu.Unlock()
	response, err := c.metadata(ctx, "project/project-id")
	if err != nil {
		return "", &controlFlagPollError{failure: PollFailureMetadata}
	}
	defer response.Body.Close()
	value := ""
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		body, readErr := io.ReadAll(response.Body)
		if readErr != nil {
			return "", &controlFlagPollError{failure: PollFailureMetadata}
		}
		value = strings.TrimSpace(string(body))
	}
	if !metadataProjectIDRegexp.MatchString(value) {
		return "", &controlFlagPollError{failure: PollFailureMetadata}
	}
	c.mu.Lock()
	c.projectID = value
	c.mu.Unlock()
	return value, nil
}

func (c *ControlFlagChannel[Flags]) readAccessToken(ctx context.Context) (string, error) {
	now := time.Now().UnixMilli()
	c.mu.Lock()
	if c.accessToken != nil && now < c.accessToken.refreshAt {
		value := c.accessToken.value
		c.mu.Unlock()
		return value, nil
	}
	c.mu.Unlock()
	response, err := c.metadata(ctx, "instance/service-accounts/default/token")
	if err != nil {
		return "", &controlFlagPollError{failure: PollFailureMetadata}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", &controlFlagPollError{failure: PollFailureMetadata}
	}
	var body struct {
		AccessToken *string  `json:"access_token"`
		ExpiresIn   *float64 `json:"expires_in"`
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		return "", &controlFlagPollError{failure: PollFailureMetadata}
	}
	if body.AccessToken == nil || body.ExpiresIn == nil {
		return "", &controlFlagPollError{failure: PollFailureMetadata}
	}
	token := accessTokenValue{
		value:     *body.AccessToken,
		refreshAt: now + int64(*body.ExpiresIn*1_000) - accessTokenEarlyRefreshMs,
	}
	c.mu.Lock()
	c.accessToken = &token
	c.mu.Unlock()
	return token.value, nil
}

func (c *ControlFlagChannel[Flags]) readOnce(ctx context.Context) error {
	projectID, err := c.readProjectID(ctx)
	if err != nil {
		return err
	}
	objectURL, err := url.Parse(storageRoot + "/b/" + projectID + "-relay-control/o/" + url.PathEscape(c.objectName))
	if err != nil {
		return &controlFlagPollError{failure: PollFailureMalformed}
	}
	query := objectURL.Query()
	query.Set("alt", "media")
	c.mu.Lock()
	seenGeneration := c.seenGeneration
	appliedGeneration := c.applied.Generation
	c.mu.Unlock()
	if seenGeneration > 0 {
		query.Set("ifGenerationNotMatch", strconv.FormatInt(seenGeneration, 10))
	}
	objectURL.RawQuery = query.Encode()
	token, err := c.readAccessToken(ctx)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, objectURL.String(), nil)
	if err != nil {
		return &controlFlagPollError{failure: PollFailureNetwork}
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := c.httpClient.Do(request)
	if err != nil {
		return &controlFlagPollError{failure: PollFailureNetwork}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotModified {
		return nil
	}
	if response.StatusCode == http.StatusUnauthorized {
		c.mu.Lock()
		c.accessToken = nil
		c.mu.Unlock()
	}
	if response.StatusCode == http.StatusNotFound {
		return &controlFlagPollError{failure: PollFailureNotFound}
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return &controlFlagPollError{failure: PollFailureHTTP}
	}
	generation, parseErr := strconv.ParseInt(response.Header.Get("x-goog-generation"), 10, 64)
	if parseErr != nil || generation <= 0 {
		return &controlFlagPollError{failure: PollFailureMalformed}
	}
	if generation <= appliedGeneration {
		return nil
	}
	text, readErr := readBounded(response.Body, maxObjectBytes)
	if readErr != nil {
		return &controlFlagPollError{failure: PollFailureMalformed}
	}
	parsed := c.parse([]byte(text))
	if parsed == nil {
		return &controlFlagPollError{failure: PollFailureVoid}
	}
	// Mark seen only after a complete read or later 304s strand a truncated write forever.
	c.mu.Lock()
	c.seenGeneration = generation
	applied := AppliedControlFlags[Flags]{Generation: generation, Flags: parsed.Flags}
	if len(parsed.IgnoredKeys) > 0 {
		applied.IgnoredKeys = parsed.IgnoredKeys
	}
	c.applied = applied
	c.mu.Unlock()
	logFields := map[string]any{
		"event":      c.appliedEvent,
		"generation": applied.Generation,
		"flags":      applied.Flags,
	}
	if len(applied.IgnoredKeys) > 0 {
		logFields["ignoredKeys"] = applied.IgnoredKeys
	}
	logJSON(logFields)
	if c.onApplied != nil {
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					reason := "unknown"
					if err, ok := recovered.(error); ok {
						reason = err.Error()
					}
					logJSON(map[string]any{
						"event":  "orca_relay_control_flags_listener_failed",
						"object": c.objectName,
						"reason": reason,
					})
				}
			}()
			c.onApplied(applied)
		}()
	}
	return nil
}

func readBounded(body io.Reader, maxBytes int64) (string, error) {
	if body == nil {
		return "", nil
	}
	var buffer strings.Builder
	written, err := io.Copy(&buffer, io.LimitReader(body, maxBytes+1))
	if err != nil {
		return "", err
	}
	if written > maxBytes {
		return "", errors.New("object too large")
	}
	return buffer.String(), nil
}

type controlFlagPollError struct {
	failure PollFailure
}

func (e *controlFlagPollError) Error() string { return string(e.failure) }

func logJSON(fields map[string]any) {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	println(string(encoded))
}
