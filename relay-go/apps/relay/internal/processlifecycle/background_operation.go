package processlifecycle

// Port of cloud/apps/relay/src/process-lifecycle/relay-background-operation.ts.

import (
	"fmt"
	"os"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability/relayerror"
)

// WarnFunc receives one redacted failure line.
type WarnFunc func(message string)

// RunRelayBackgroundOperation logs failed sweep steps; swallowed cleanup
// failures have stalled production rehoming for hours. Dependency outages must
// fail readiness without crashing liveness.
func RunRelayBackgroundOperation(
	operation func() error,
	failureMessage string,
	warn WarnFunc,
) {
	if warn == nil {
		warn = func(message string) { fmt.Fprintln(os.Stderr, message) }
	}
	if err := operation(); err != nil {
		warn(fmt.Sprintf("%s: %s", failureMessage, relayerror.Describe(err)))
	}
}
