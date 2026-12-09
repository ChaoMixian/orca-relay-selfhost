package processhost

import (
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	probeIntervalMs     = 25
	subprocessTimeoutMs = 2_000
	maxPSOutputBytes    = 8 * 1024 * 1024
)

// SignalProcessTree signals a whole tree. POSIX children must be detached:
// signaling -pid targets the process group.
func SignalProcessTree(child *Child, signal os.Signal) (bool, error) {
	pid, hasPid := child.Pid()
	if !hasPid || pid <= 0 {
		killRoot(child, signal)
		return true, nil
	}
	if currentPlatform() == "win32" {
		// A tracked taskkill may have killed the root already; join its verdict before checking exit.
		if tracked := TrackedWindowsTreeKill(child); tracked != nil {
			return waitForWindowsTreeKillDefault(tracked), nil
		}
		// A reaped Windows PID can be reused; root exit alone does not prove descendants are gone.
		if childProcessHasExited(child) {
			killRoot(child, signal)
			return false, nil
		}
		return taskkillTree(child, pid, signal)
	}
	if !AdmitProcessTreeKill(ProcessTreeKill{Pid: pid, Site: "run-process-tree", Scope: KillScopePosixGroup}) {
		// Refuse the group kill but still terminate the root through its handle.
		killRoot(child, signal)
		return false, nil
	}
	posixSignal := syscall.SIGTERM
	if signal != nil {
		if converted, ok := signal.(syscall.Signal); ok {
			posixSignal = converted
		}
	} else {
		posixSignal = syscall.SIGTERM
	}
	if err := killProcessGroup(pid, posixSignal); err != nil {
		return !processGroupExists(pid), nil
	}
	return true, nil
}

// ForceTerminateProcessTree sends SIGKILL and waits briefly for POSIX quiescence.
func ForceTerminateProcessTree(child *Child) (bool, error) {
	signaled, err := SignalProcessTree(child, syscall.SIGKILL)
	if err != nil || !signaled {
		return false, err
	}
	pid, hasPid := child.Pid()
	if currentPlatform() != "win32" && hasPid && pid > 0 {
		return waitForPosixProcessGroupQuiescence(pid), nil
	}
	return true, nil
}

// ChildProcessHasExited reports whether an exit code or signal was observed.
func ChildProcessHasExited(child *Child) bool { return childProcessHasExited(child) }

func childProcessHasExited(child *Child) bool { return child.Exited() }

func taskkillTree(child *Child, rootPid int, signal os.Signal) (bool, error) {
	if !AdmitProcessTreeKill(ProcessTreeKill{Pid: rootPid, Site: "run-process-tree", Scope: KillScopeWinTaskkillTree}) {
		killRoot(child, signal)
		return false, nil
	}
	kill := StartWindowsTreeKill(child, rootPid, func() { killRoot(child, signal) })
	return waitForWindowsTreeKillDefault(kill), nil
}

// PosixProcessGroupQuiet reads the process table once; true only when the group
// is gone or every member is a zombie. A failed read proves nothing.
func PosixProcessGroupQuiet(processGroupID int) bool {
	if !processGroupExists(processGroupID) {
		return true
	}
	states, ok := readPosixProcessGroupStates(processGroupID)
	if !ok {
		return false
	}
	for _, state := range states {
		if len(state) == 0 || state[0] != 'Z' {
			return false
		}
	}
	return true
}

func waitForPosixProcessGroupQuiescence(processGroupID int) bool {
	deadline := time.Now().Add(time.Duration(subprocessTimeoutMs) * time.Millisecond)
	for {
		if !processGroupExists(processGroupID) {
			return true
		}
		states, ok := readPosixProcessGroupStates(processGroupID)
		if ok {
			quiet := true
			for _, state := range states {
				if len(state) == 0 || state[0] != 'Z' {
					quiet = false
					break
				}
			}
			if quiet {
				return true
			}
		} else if !processGroupExists(processGroupID) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(time.Duration(probeIntervalMs) * time.Millisecond)
	}
}

type groupStates map[int][]string

type tableRead struct {
	done   chan struct{}
	groups groupStates
	ok     bool
}

var (
	tableMu          sync.Mutex
	runningTableRead *tableRead
	queuedTableRead  *tableRead
)

// readTableAfterNow shares one table read among concurrent group waits, but a
// queued read starts after earlier waiters asked: an older snapshot can miss a
// newer group.
func readTableAfterNow() *tableRead {
	tableMu.Lock()
	if runningTableRead == nil {
		read := &tableRead{done: make(chan struct{})}
		runningTableRead = read
		tableMu.Unlock()
		go executeTableRead(read)
		return read
	}
	if queuedTableRead == nil {
		read := &tableRead{done: make(chan struct{})}
		queuedTableRead = read
		previous := runningTableRead
		tableMu.Unlock()
		go func() {
			<-previous.done
			tableMu.Lock()
			if queuedTableRead == read {
				queuedTableRead = nil
			}
			runningTableRead = read
			tableMu.Unlock()
			executeTableRead(read)
		}()
		return read
	}
	read := queuedTableRead
	tableMu.Unlock()
	return read
}

func executeTableRead(read *tableRead) {
	output, ok := readPosixProcessTable()
	if ok {
		read.groups = indexGroupStates(output)
	}
	read.ok = read.groups != nil
	tableMu.Lock()
	if runningTableRead == read {
		runningTableRead = nil
	}
	tableMu.Unlock()
	close(read.done)
}

func indexGroupStates(output string) groupStates {
	groups := make(groupStates)
	start := 0
	for start <= len(output) {
		end := start
		for end < len(output) && output[end] != '\n' {
			end++
		}
		line := trimSpaces(output[start:end])
		idText, rest := splitFirstField(line)
		if idText != "" {
			if id, err := strconv.Atoi(idText); err == nil {
				state, _ := splitFirstField(rest)
				if state != "" {
					groups[id] = append(groups[id], state)
				}
			}
		}
		if end >= len(output) {
			break
		}
		start = end + 1
	}
	return groups
}

func trimSpaces(value string) string {
	for len(value) > 0 && (value[0] == ' ' || value[0] == '\t' || value[0] == '\r') {
		value = value[1:]
	}
	for len(value) > 0 {
		last := value[len(value)-1]
		if last != ' ' && last != '\t' && last != '\r' {
			break
		}
		value = value[:len(value)-1]
	}
	return value
}

func splitFirstField(value string) (string, string) {
	for i, char := range value {
		if char == ' ' || char == '\t' {
			rest := value[i:]
			for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
				rest = rest[1:]
			}
			return value[:i], rest
		}
	}
	return value, ""
}

func readPosixProcessGroupStates(processGroupID int) ([]string, bool) {
	read := readTableAfterNow()
	<-read.done
	if !read.ok {
		return nil, false
	}
	return read.groups[processGroupID], true
}

func readPosixProcessTable() (string, bool) {
	cmd := exec.Command("ps", "-axo", "pgid=,state=")
	cmd.Stdout = nil
	cmd.Stderr = nil
	configureHideWindow(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", false
	}
	if err := cmd.Start(); err != nil {
		return "", false
	}
	done := make(chan struct{})
	var output []byte
	var truncated bool
	go func() {
		defer close(done)
		buffer := make([]byte, 32*1024)
		for {
			n, readErr := stdout.Read(buffer)
			if n > 0 {
				if len(output)+n > maxPSOutputBytes {
					truncated = true
					_, _ = stdout.Read(make([]byte, 32*1024))
					break
				}
				output = append(output, buffer[:n]...)
			}
			if readErr != nil {
				return
			}
		}
	}()
	timer := time.AfterFunc(time.Duration(subprocessTimeoutMs)*time.Millisecond, func() {
		_ = cmd.Process.Kill()
	})
	err = cmd.Wait()
	timer.Stop()
	<-done
	if err != nil || truncated {
		return "", false
	}
	return string(output), true
}

func killRoot(child *Child, signal os.Signal) {
	_ = child.Kill(signal)
}
