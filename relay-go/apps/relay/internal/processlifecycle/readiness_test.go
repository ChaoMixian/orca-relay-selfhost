package processlifecycle

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

type readinessDatabase struct {
	err error
}

func (d readinessDatabase) Query(context.Context, string, []any) ([]database.SqlRow, error) {
	return nil, d.err
}

func response(status int) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"keys":[]}`))}
}

func TestRelayReadinessGraceAndObservation(t *testing.T) {
	clock := time.Date(2026, 10, 11, 13, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	fetchUp := true
	var observations []RelayReadinessObservation
	var events []RelayReadinessGraceEvent
	probe := createTestReadiness(relayReadinessOptions{
		fetch: func(context.Context, *http.Request) (*http.Response, error) {
			if !fetchUp {
				return nil, errors.New("fetch failed")
			}
			return response(http.StatusOK), nil
		},
		now:           now,
		observe:       func(observation RelayReadinessObservation) { observations = append(observations, observation) },
		observeGrace:  func(event RelayReadinessGraceEvent) { events = append(events, event) },
		cacheMs:       0,
		jwksGraceMs:   60_000,
		sqlGraceMs:    180_000,
		databaseError: nil,
	})
	ctx := context.Background()
	if !probe.Check(ctx) {
		t.Fatal("healthy dependencies must be ready")
	}
	if len(observations) != 1 || !observations[0].Ready || observations[0].Failure != nil {
		t.Fatalf("observations = %+v", observations)
	}

	fetchUp = false
	clock = clock.Add(1 * time.Second)
	if !probe.Check(ctx) {
		t.Fatal("JWKS inside its grace window must stay ready")
	}
	if len(observations) != 2 || !observations[1].Ready || !observations[1].Degraded ||
		observations[1].Failure == nil || *observations[1].Failure != RelayReadinessFailureJwksFetchFailed ||
		len(observations[1].DegradedDependencies) != 1 {
		t.Fatalf("degraded observation = %+v", observations[1])
	}
	if len(events) != 1 || events[0].Grace != "entered" || events[0].Dependency != RelayReadinessDependencyJwks {
		t.Fatalf("events = %+v", events)
	}
	if degraded := probe.DegradedDependencies(); len(degraded) != 1 || degraded[0] != RelayReadinessDependencyJwks {
		t.Fatalf("degraded = %+v", degraded)
	}

	clock = clock.Add(61 * time.Second)
	if probe.Check(ctx) {
		t.Fatal("JWKS past its grace window must fail readiness")
	}
	if len(events) != 2 || events[1].Grace != "expired" {
		t.Fatalf("events = %+v", events)
	}
	if len(probe.DegradedDependencies()) != 0 || len(probe.FailingDependencies()) != 1 {
		t.Fatalf("degraded=%+v failing=%+v", probe.DegradedDependencies(), probe.FailingDependencies())
	}
}

func TestRelayReadinessTimeoutClassification(t *testing.T) {
	clock := time.Now()
	var observation RelayReadinessObservation
	probe := createTestReadiness(relayReadinessOptions{
		fetch: func(context.Context, *http.Request) (*http.Response, error) {
			return nil, context.DeadlineExceeded
		},
		now:           func() time.Time { return clock },
		cacheMs:       0,
		jwksGraceMs:   0,
		sqlGraceMs:    0,
		observe:       func(value RelayReadinessObservation) { observation = value },
		databaseError: nil,
	})
	if probe.Check(context.Background()) {
		t.Fatal("timeout must fail readiness")
	}
	if observation.Failure == nil || *observation.Failure != RelayReadinessFailureJwksTimedOut {
		t.Fatalf("observation = %+v", observation)
	}
}

func TestRelayLocalReadinessComposition(t *testing.T) {
	listening := false
	loaded := false
	reloadStarted := make(chan struct{}, 1)
	probe := CreateRelayLocalReadiness(RelayLocalReadinessInput{
		Listening: func() bool { return listening },
		Keys: RelayLocalReadinessKeys{
			JWKS: func() any {
				if loaded {
					return struct{}{}
				}
				return nil
			},
			Reload: func(context.Context) error {
				reloadStarted <- struct{}{}
				return errors.New("still down")
			},
		},
		FailingDependencies: func() []RelayReadinessDependency {
			return []RelayReadinessDependency{RelayReadinessDependencySQL}
		},
	})
	if verdict := probe(); verdict.Ready || verdict.Reason != RelayLocalReadinessReasonNotListening {
		t.Fatalf("verdict = %+v", verdict)
	}
	listening = true
	if verdict := probe(); verdict.Ready || verdict.Reason != RelayLocalReadinessReasonKeysNotLoaded {
		t.Fatalf("verdict = %+v", verdict)
	}
	select {
	case <-reloadStarted:
	case <-time.After(time.Second):
		t.Fatal("key reload must start")
	}
	loaded = true
	verdict := probe()
	if !verdict.Ready || len(verdict.Failing) != 1 || verdict.Failing[0] != RelayReadinessDependencySQL {
		t.Fatalf("verdict = %+v", verdict)
	}
}

type relayReadinessOptions struct {
	fetch         FetchFunc
	now           func() time.Time
	observe       func(RelayReadinessObservation)
	observeGrace  func(RelayReadinessGraceEvent)
	cacheMs       int64
	jwksGraceMs   int64
	sqlGraceMs    int64
	databaseError error
}

func createTestReadiness(options relayReadinessOptions) RelayReadinessProbe {
	return CreateRelayReadiness(
		readinessDatabase{err: options.databaseError},
		"https://auth.example/jwks.json",
		RelayReadinessOptions{
			Fetch:        options.fetch,
			CacheMs:      &options.cacheMs,
			JwksGraceMs:  &options.jwksGraceMs,
			SqlGraceMs:   &options.sqlGraceMs,
			Now:          options.now,
			Observe:      options.observe,
			ObserveGrace: options.observeGrace,
		},
	)
}
