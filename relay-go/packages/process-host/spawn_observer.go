package processhost

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"sync"
	"time"
)

// SpawnObserver receives diagnostics for every process-host spawn.
type SpawnObserver func(command string, args []string, blockMs int64)

// E2ESpawnLogEnv is the e2e spawn log destination variable.
const E2ESpawnLogEnv = "ORCA_E2E_SPAWN_LOG"

// E2EUserDataDirEnv must also be set for the e2e spawn log to write argv.
const E2EUserDataDirEnv = "ORCA_E2E_USER_DATA_DIR"

var (
	observerMu    sync.Mutex
	spawnObserver SpawnObserver
)

// e2eSpawnLog returns the log path only when the e2e mode variable is also set.
func e2eSpawnLog() string {
	userData := os.Getenv(E2EUserDataDirEnv)
	log := os.Getenv(E2ESpawnLogEnv)
	if userData != "" && log != "" {
		return log
	}
	return ""
}

// SetSpawnObserver installs the process-wide spawn observer.
func SetSpawnObserver(next SpawnObserver) {
	observerMu.Lock()
	spawnObserver = next
	observerMu.Unlock()
}

var spawnStackFilter = regexp.MustCompile(`\((node:|<anonymous>)|^at (new Promise|process\.)`)

// NotifySpawnObserver reports a spawn to the observer and the e2e log.
func NotifySpawnObserver(command string, args []string, blockMs int64) {
	observerMu.Lock()
	observer := spawnObserver
	observerMu.Unlock()
	if observer != nil {
		observer(command, args, blockMs)
	}
	log := e2eSpawnLog()
	if log == "" {
		return
	}
	// The caller's stack lets a guard name what launched a spawn it flags.
	stack := callerStack()
	entry := map[string]any{
		"file":  command,
		"args":  args,
		"at":    time.Now().UnixMilli(),
		"stack": stack,
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return
	}
	file, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer file.Close()
	_, _ = file.Write(append(encoded, '\n'))
}

func callerStack() []string {
	callers := make([]uintptr, 64)
	count := runtime.Callers(3, callers)
	frames := runtime.CallersFrames(callers[:count])
	stack := make([]string, 0, 30)
	for len(stack) < 30 {
		frame, more := frames.Next()
		line := fmt.Sprintf("%s (%s:%d)", frame.Function, frame.File, frame.Line)
		if !spawnStackFilter.MatchString(line) {
			stack = append(stack, line)
		}
		if !more {
			break
		}
	}
	return stack
}

// HasSpawnObserver reports whether diagnostics are enabled.
func HasSpawnObserver() bool {
	observerMu.Lock()
	has := spawnObserver != nil
	observerMu.Unlock()
	return has || e2eSpawnLog() != ""
}
