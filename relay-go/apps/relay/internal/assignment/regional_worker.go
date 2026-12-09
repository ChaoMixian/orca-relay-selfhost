package assignment

// Port of cloud/apps/relay/src/assignment/regional-rehome/regional-rehome-trust-probe.ts
// and regional-rehome-worker.ts.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	RegionalRehomeTrustProbeAttemptID = "00000000-0000-4000-8000-000000000001"
	RegionalRehomeTrustProbeUserID    = "regional-rehome-trust-probe"
	RegionalRehomeTrustProbeHostID    = "trustprobe000001"
	sourceProbeTimeoutMS              = 10_000
)

// RegionalRehomeTrustProbeResult is the probe answer.
type RegionalRehomeTrustProbeResult struct {
	V                             int
	DedicatedIdentity             RegionalRehomeTrustProbeIdentity
	SharedRuntimeIdentityRejected bool
	Proven                        bool
}

// RegionalRehomeTrustProbeIdentity is the dedicated identity block.
type RegionalRehomeTrustProbeIdentity struct {
	Accepted      bool
	FirstOutcome  string
	SecondOutcome string
	Idempotent    bool
}

// RegionalRehomeTrustProbeInput is the probe input.
type RegionalRehomeTrustProbeInput struct {
	SourceCellURL         string
	SourceCellID          string
	SourceCellIncarnation string
	Audience              string
	IdentityToken         func(audience string) (string, error)
	HTTPClient            *http.Client
}

type sourceProbeResponse struct {
	V                             int    `json:"v"`
	Outcome                       string `json:"outcome"`
	SharedRuntimeIdentityRejected bool   `json:"sharedRuntimeIdentityRejected"`
}

// ProbeRegionalRehomeTrust probes a source cell's dedicated identity.
func ProbeRegionalRehomeTrust(ctx context.Context, input RegionalRehomeTrustProbeInput) (RegionalRehomeTrustProbeResult, error) {
	token, err := input.IdentityToken(input.Audience)
	if err != nil {
		return RegionalRehomeTrustProbeResult{}, err
	}
	body, _ := json.Marshal(struct {
		V                     int    `json:"v"`
		AttemptID             string `json:"attemptId"`
		UserID                string `json:"userId"`
		RelayHostID           string `json:"relayHostId"`
		SourceCellID          string `json:"sourceCellId"`
		SourceCellIncarnation string `json:"sourceCellIncarnation"`
		SourceAssignmentEpoch int    `json:"sourceAssignmentEpoch"`
		GraceMs               int    `json:"graceMs"`
	}{
		V: 1, AttemptID: RegionalRehomeTrustProbeAttemptID,
		UserID: RegionalRehomeTrustProbeUserID, RelayHostID: RegionalRehomeTrustProbeHostID,
		SourceCellID: input.SourceCellID, SourceCellIncarnation: input.SourceCellIncarnation,
		SourceAssignmentEpoch: 1, GraceMs: 0,
	})
	client := input.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: sourceProbeTimeoutMS * time.Millisecond}
	}
	endpoint, err := absoluteURLPath(input.SourceCellURL, "/v1/admin/host-drain")
	if err != nil {
		return RegionalRehomeTrustProbeResult{}, err
	}
	call := func() (sourceProbeResponse, error) {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return sourceProbeResponse{}, err
		}
		request.Header.Set("authorization", "Bearer "+token)
		request.Header.Set("content-type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			return sourceProbeResponse{}, err
		}
		defer response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return sourceProbeResponse{}, fmt.Errorf("regional_rehome_trust_probe_source_%d", response.StatusCode)
		}
		payload, err := io.ReadAll(response.Body)
		if err != nil {
			return sourceProbeResponse{}, err
		}
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.DisallowUnknownFields()
		var parsed sourceProbeResponse
		if err := decoder.Decode(&parsed); err != nil {
			return sourceProbeResponse{}, errors.New("regional_rehome_trust_probe_source_invalid_response")
		}
		switch parsed.Outcome {
		case "accepted", "already-accepted", "host-not-connected":
		default:
			return sourceProbeResponse{}, errors.New("regional_rehome_trust_probe_source_invalid_response")
		}
		if parsed.V != 1 || !parsed.SharedRuntimeIdentityRejected {
			return sourceProbeResponse{}, errors.New("regional_rehome_trust_probe_source_invalid_response")
		}
		return parsed, nil
	}
	first, err := call()
	if err != nil {
		return RegionalRehomeTrustProbeResult{}, err
	}
	second, err := call()
	if err != nil {
		return RegionalRehomeTrustProbeResult{}, err
	}
	idempotent := first.Outcome == second.Outcome
	sharedRejected := first.SharedRuntimeIdentityRejected && second.SharedRuntimeIdentityRejected
	proven := first.Outcome == "host-not-connected" && second.Outcome == "host-not-connected" &&
		idempotent && sharedRejected
	if !proven {
		return RegionalRehomeTrustProbeResult{}, errors.New("regional_rehome_trust_probe_not_proven")
	}
	return RegionalRehomeTrustProbeResult{
		V: 1,
		DedicatedIdentity: RegionalRehomeTrustProbeIdentity{
			Accepted: true, FirstOutcome: first.Outcome, SecondOutcome: second.Outcome, Idempotent: idempotent,
		},
		SharedRuntimeIdentityRejected: sharedRejected,
		Proven:                        proven,
	}, nil
}

// IsRegionalRehomeTrustProbe recognizes the probe request.
func IsRegionalRehomeTrustProbe(attemptID, userID, relayHostID string, sourceAssignmentEpoch, graceMs int64) bool {
	return attemptID == RegionalRehomeTrustProbeAttemptID &&
		userID == RegionalRehomeTrustProbeUserID &&
		relayHostID == RegionalRehomeTrustProbeHostID &&
		sourceAssignmentEpoch == 1 && graceMs == 0
}

// RegionalRehomeWorkerConfig is the assignment-facing config subset.
type RegionalRehomeWorkerConfig struct {
	Role                          string
	RehomeAudience                *string
	RehomeDirectorServiceAccount  *string
	RegionCorrectionCohortPercent *int64
}

// RegionalRehomeWorkerOptions configures the worker.
type RegionalRehomeWorkerOptions struct {
	HTTPClient       *http.Client
	IdentityToken    func(audience string) (string, error)
	Now              func() int64
	IntervalMs       *int64
	RequestTimeoutMs *int64
	Random           func() float64
	SafetySnapshot   func() RegionalRehomeSafetySnapshot
}

// RegionalRehomeWorker is a running poller.
type RegionalRehomeWorker struct {
	stop func()
	run  func() error
}

// Run executes one poll.
func (w *RegionalRehomeWorker) Run() error { return w.run() }

// Stop stops the poller.
func (w *RegionalRehomeWorker) Stop() { w.stop() }

// StartRegionalRehomeWorker starts the worker, or nil when unconfigured.
func StartRegionalRehomeWorker(config RegionalRehomeWorkerConfig, assignments *RelayAssignmentStore, options RegionalRehomeWorkerOptions) *RegionalRehomeWorker {
	if config.Role != "director" || config.RehomeAudience == nil ||
		config.RehomeDirectorServiceAccount == nil || options.SafetySnapshot == nil {
		return nil
	}
	audience := *config.RehomeAudience
	safetySnapshot := options.SafetySnapshot
	client := options.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	tokenProvider := options.IdentityToken
	if tokenProvider == nil {
		tokenProvider = func(audience string) (string, error) {
			return GoogleMetadataIdentityToken(context.Background(), audience, client)
		}
	}
	requestTimeoutMs := int64(10_000)
	if options.RequestTimeoutMs != nil {
		requestTimeoutMs = *options.RequestTimeoutMs
	}
	var stopped bool
	inFlight := false
	runOnce := func() error {
		if stopped || inFlight {
			return nil
		}
		inFlight = true
		defer func() { inFlight = false }()
		safety := safetySnapshot()
		candidates, err := assignments.SelectIdleRegionalRehomeCandidates(context.Background(), &safety)
		if err != nil {
			return err
		}
		if len(candidates) == 0 {
			return nil
		}
		token, err := tokenProvider(audience)
		if err != nil {
			return err
		}
		outcomes := make(map[string]int64)
		tally := func(key string) { outcomes[key]++ }
		var stoppedBy *string
		for _, candidate := range candidates {
			if stopped {
				break
			}
			requestSafety := safetySnapshot()
			request := struct {
				relaycontract.IdleRegionalRehomeRequest
				CohortPercent  int64                        `json:"cohortPercent"`
				DirectorSafety RegionalRehomeSafetySnapshot `json:"directorSafety"`
			}{IdleRegionalRehomeRequest: candidate.IdleRegionalRehomeRequest}
			request.CohortPercent = derefInt(config.RegionCorrectionCohortPercent, 0)
			request.DirectorSafety = requestSafety
			payload, _ := json.Marshal(request)
			endpoint, err := absoluteURLPath(candidate.SourceCellURL, "/v1/admin/host-idle-rehome")
			if err != nil {
				tally("failed")
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(requestTimeoutMs)*time.Millisecond)
			httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
			if err != nil {
				cancel()
				tally("failed")
				continue
			}
			httpRequest.Header.Set("authorization", "Bearer "+token)
			httpRequest.Header.Set("content-type", "application/json")
			response, err := client.Do(httpRequest)
			if err != nil {
				cancel()
				tally("failed")
				warnJSON(map[string]any{"event": "orca_relay_idle_rehome_request_failed", "reason": err.Error()})
				continue
			}
			responsePayload, readErr := io.ReadAll(response.Body)
			response.Body.Close()
			cancel()
			if readErr == nil && (response.StatusCode < 200 || response.StatusCode >= 300) {
				readErr = fmt.Errorf("regional_rehome_source_%d", response.StatusCode)
			}
			if readErr != nil {
				tally("failed")
				warnJSON(map[string]any{"event": "orca_relay_idle_rehome_request_failed", "reason": readErr.Error()})
				continue
			}
			body, parseErr := relaycontract.ParseIdleRegionalRehomeResponse(responsePayload)
			if parseErr != nil {
				tally("failed")
				warnJSON(map[string]any{"event": "orca_relay_idle_rehome_request_failed", "reason": parseErr.Error()})
				continue
			}
			key := string(body.Outcome)
			if body.Reason != nil {
				key = string(body.Outcome) + ":" + string(*body.Reason)
			}
			tally(key)
			if body.Outcome == relaycontract.IdleRegionalRehomeOutcomeCommitted {
				warnJSON(map[string]any{
					"event":        "orca_relay_idle_rehome_committed",
					"sourceCellId": candidate.SourceCellID,
					"targetCellId": candidate.TargetCellID,
				})
				value := "committed"
				stoppedBy = &value
				break
			}
			if body.Outcome == relaycontract.IdleRegionalRehomeOutcomeDeferred &&
				relaycontract.IsGlobalIdleRegionalRehomeDeferral(body.Reason) {
				value := string(*body.Reason)
				stoppedBy = &value
				break
			}
		}
		var dispatched int64
		for _, count := range outcomes {
			dispatched += count
		}
		stoppedValue := any(nil)
		if stoppedBy != nil {
			stoppedValue = *stoppedBy
		}
		warnJSON(map[string]any{
			"event":      "orca_relay_idle_rehome_dispatch_summary",
			"candidates": len(candidates),
			"dispatched": dispatched,
			"stoppedBy":  stoppedValue,
			"outcomes":   outcomes,
		})
		return nil
	}
	intervalMs := int64(6_000)
	if options.IntervalMs != nil {
		intervalMs = *options.IntervalMs
	} else {
		intervalMs = JitteredSweepIntervalMs(6_000, options.Random)
	}
	run := func() error {
		if err := runOnce(); err != nil {
			warnJSON(map[string]any{"event": "orca_relay_regional_rehome_poll_failed", "reason": err.Error()})
		}
		return nil
	}
	stopCh := make(chan struct{})
	go func() {
		_ = run()
		ticker := time.NewTicker(time.Duration(intervalMs) * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				_ = run()
			case <-stopCh:
				return
			}
		}
	}()
	return &RegionalRehomeWorker{
		run: run,
		stop: func() {
			stopped = true
			close(stopCh)
		},
	}
}

// absoluteURLPath replaces the base path exactly as the TypeScript `new URL`.
func absoluteURLPath(base, path string) (string, error) {
	parsed, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	parsed.Path = path
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String(), nil
}

// JitteredSweepIntervalMs spreads sweep arrivals.
func JitteredSweepIntervalMs(baseMs int64, random func() float64) int64 {
	if random == nil {
		random = rand.Float64
	}
	return baseMs + int64(random()*float64(baseMs)*0.2)
}

// GoogleMetadataIdentityToken reads a Google metadata identity token.
func GoogleMetadataIdentityToken(ctx context.Context, audience string, client *http.Client) (string, error) {
	endpoint := "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=" +
		url.QueryEscape(audience) + "&format=full"
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Metadata-Flavor", "Google")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("metadata_identity_%d", response.StatusCode)
	}
	payload, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(payload))
	if len(token) == 0 || len(token) > 16*1024 {
		return "", errors.New("metadata_identity_invalid")
	}
	return token, nil
}
