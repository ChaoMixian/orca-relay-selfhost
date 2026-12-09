package processhost

import "sync"

// ProcessTreeKillScope identifies what a tree walk targets.
type ProcessTreeKillScope string

const (
	KillScopeWinTaskkillTree ProcessTreeKillScope = "win-taskkill-tree"
	KillScopePosixGroup      ProcessTreeKillScope = "posix-process-group"
)

// ProcessTreeKill describes one tree walk a gate may refuse.
type ProcessTreeKill struct {
	Pid   int
	Site  string
	Scope ProcessTreeKillScope
}

// ProcessTreeKillGate decides whether a PID-based tree walk may proceed.
type ProcessTreeKillGate func(ProcessTreeKill) bool

var (
	killGateMu sync.Mutex
	killGate   ProcessTreeKillGate
)

// SetProcessTreeKillGate installs the tree-kill guard.
func SetProcessTreeKillGate(next ProcessTreeKillGate) {
	killGateMu.Lock()
	killGate = next
	killGateMu.Unlock()
}

// AdmitProcessTreeKill consults the gate. A panic or missing gate admits the walk.
func AdmitProcessTreeKill(kill ProcessTreeKill) (admitted bool) {
	killGateMu.Lock()
	gate := killGate
	killGateMu.Unlock()
	if gate == nil {
		return true
	}
	defer func() {
		if recover() != nil {
			// Diagnostics must never turn a successful termination into a failed one.
			admitted = true
		}
	}()
	return gate(kill)
}
