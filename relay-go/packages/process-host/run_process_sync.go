package processhost

import (
	"fmt"
	"io"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"
)

// SyncOutputLimitError mirrors Node's ENOBUFS for spawnSync output overflow.
type SyncOutputLimitError struct{ Limit int }

func (e *SyncOutputLimitError) Error() string {
	return fmt.Sprintf("spawnSync ENOBUFS: output exceeded %d bytes", e.Limit)
}

// Code reports Node's stable error code.
func (e *SyncOutputLimitError) Code() string { return "ENOBUFS" }

// RunProcessSync runs a child to completion. Prefer RunProcess; reserve blocking
// execution for synchronous entry points and teardown.
func RunProcessSync(spec ProcessSpec) (ProcessResult, error) {
	resolved, err := ResolveSpawn(spec, currentPlatform())
	if err != nil {
		return ProcessResult{}, err
	}
	var observer func(string, []string, int64)
	if HasSpawnObserver() {
		observer = NotifySpawnObserver
	}
	child, err := spawnNativeProcess(resolved.File, resolved.Args, resolved.Options, nil, observer)
	if err != nil {
		return ProcessResult{}, err
	}
	cmd := child.getCmd()

	if stdin := child.StdinPipe(); stdin != nil {
		if len(spec.Input) > 0 {
			if _, writeErr := stdin.Write(spec.Input); writeErr != nil {
				_ = stdin.Close()
				termSync(cmd)
				_ = cmd.Wait()
				return ProcessResult{}, writeErr
			}
		}
		_ = stdin.Close()
	}

	limit := maxOutputValue(&spec)
	var stdoutBytes, stderrBytes []byte
	var overflow bool
	var overflowMu sync.Mutex
	readPipe := func(pipe io.ReadCloser, target *[]byte) {
		if pipe == nil {
			return
		}
		defer pipe.Close()
		buffer := make([]byte, 32*1024)
		var collected []byte
		total := 0
		for {
			n, readErr := pipe.Read(buffer)
			if n > 0 {
				total += n
				remaining := limit - len(collected)
				if remaining > 0 {
					if n > remaining {
						collected = append(collected, buffer[:remaining]...)
					} else {
						collected = append(collected, buffer[:n]...)
					}
				}
				if total > limit {
					overflowMu.Lock()
					overflow = true
					overflowMu.Unlock()
					termSync(cmd)
				}
			}
			if readErr != nil {
				break
			}
		}
		*target = collected
	}

	var readers sync.WaitGroup
	readers.Add(2)
	go func() { defer readers.Done(); readPipe(child.StdoutPipe(), &stdoutBytes) }()
	go func() { defer readers.Done(); readPipe(child.StderrPipe(), &stderrBytes) }()

	timeout, hasTimeout := timeoutValue(&spec)
	var timedOut atomic.Bool
	var timer *time.Timer
	if hasTimeout {
		timer = time.AfterFunc(timeout, func() {
			timedOut.Store(true)
			termSync(cmd)
		})
	}
	waitErr := cmd.Wait()
	if timer != nil {
		timer.Stop()
	}
	overflowMu.Lock()
	didOverflow := overflow
	overflowMu.Unlock()
	if didOverflow {
		if pipe := child.StdoutPipe(); pipe != nil {
			_ = pipe.Close()
		}
		if pipe := child.StderrPipe(); pipe != nil {
			_ = pipe.Close()
		}
	}
	readers.Wait()
	if didOverflow {
		return ProcessResult{}, &SyncOutputLimitError{Limit: limit}
	}
	if waitErr != nil && !isExitError(waitErr) {
		return ProcessResult{}, waitErr
	}
	code, signal := exitState(cmd.ProcessState, waitErr)
	if timedOut.Load() {
		code = nil
		signal = "SIGKILL"
	}
	result := ProcessResult{
		Code:            code,
		Signal:          signal,
		TimedOut:        timedOut.Load(),
		OutputTruncated: false,
	}
	if spec.CaptureStdoutAsBytes {
		if stdoutBytes == nil {
			stdoutBytes = []byte{}
		}
		result.StdoutBytes = stdoutBytes
	} else {
		result.Stdout = string(stdoutBytes)
	}
	if spec.CaptureStderrAsBytes {
		if stderrBytes == nil {
			stderrBytes = []byte{}
		}
		result.StderrBytes = stderrBytes
	} else {
		result.Stderr = string(stderrBytes)
	}
	return result, nil
}

func termSync(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
