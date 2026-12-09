package processlifecycle

// Port of cloud/apps/relay/src/process-lifecycle/relay-local-readiness.ts.

import (
	"context"
	"sync"
)

// RelayLocalReadinessVerdict is the composed local readiness answer.
type RelayLocalReadinessVerdict struct {
	Ready   bool
	Reason  string
	Failing []RelayReadinessDependency
}

const (
	RelayLocalReadinessReasonNotListening  = "not_listening"
	RelayLocalReadinessReasonKeysNotLoaded = "keys_not_loaded"
)

// RelayLocalReadinessKeys is the host token verifier's own key set: a fetch
// by any other client proves nothing about it.
type RelayLocalReadinessKeys struct {
	JWKS   func() any
	Reload func(ctx context.Context) error
}

// RelayLocalReadinessInput composes the listening probe with key loading and
// dependency failures.
type RelayLocalReadinessInput struct {
	Listening           func() bool
	Keys                RelayLocalReadinessKeys
	FailingDependencies func() []RelayReadinessDependency
}

// CreateRelayLocalReadiness keeps cells serving connected hosts and cached-key
// auth through dependency outages; SQL heartbeats still stop director placement.
func CreateRelayLocalReadiness(input RelayLocalReadinessInput) func() RelayLocalReadinessVerdict {
	var mu sync.Mutex
	loading := false
	return func() RelayLocalReadinessVerdict {
		if !input.Listening() {
			return RelayLocalReadinessVerdict{
				Ready:  false,
				Reason: RelayLocalReadinessReasonNotListening,
			}
		}
		if input.Keys.JWKS() == nil {
			// Keys load lazily on the first hello, which a cell outside rotation
			// never gets.
			mu.Lock()
			if !loading {
				loading = true
				go func() {
					defer func() {
						mu.Lock()
						loading = false
						mu.Unlock()
					}()
					_ = input.Keys.Reload(context.Background())
				}()
			}
			mu.Unlock()
			return RelayLocalReadinessVerdict{
				Ready:  false,
				Reason: RelayLocalReadinessReasonKeysNotLoaded,
			}
		}
		failing := []RelayReadinessDependency(nil)
		if input.FailingDependencies != nil {
			failing = input.FailingDependencies()
		}
		return RelayLocalReadinessVerdict{Ready: true, Failing: failing}
	}
}
