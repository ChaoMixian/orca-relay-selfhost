package processhost

import (
	"errors"
	"fmt"
)

// ExecFileSyncOptions configures ExecNativeFileSync.
type ExecFileSyncOptions struct {
	Cwd       string
	Env       map[string]string
	Input     []byte
	TimeoutMs *int
	MaxBuffer *int
	Stdio     *Stdio
}

// ExecFileSyncError is a nonzero or timed-out execFileSync result.
type ExecFileSyncError struct {
	Code   string
	Status *int
	Signal string
	Stdout []byte
	Stderr []byte
	Err    error
}

func (e *ExecFileSyncError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Command failed: %s (code %s)", string(e.Stderr), e.Code)
	}
	return fmt.Sprintf("Command failed: %s", string(e.Stderr))
}

func (e *ExecFileSyncError) Unwrap() error { return e.Err }

// ExecNativeFileSync runs a native executable and returns stdout. It prefers
// native resolution and retries the literal program when a candidate cannot start.
func ExecNativeFileSync(program string, args []string, options ExecFileSyncOptions) ([]byte, error) {
	timeout := options.TimeoutMs
	if timeout == nil {
		timeout = new(-1) // execFileSync has no default timeout.
	}
	maxBuffer := options.MaxBuffer
	if maxBuffer == nil {
		maxBuffer = new(1 << 20)
	}
	spec := ProcessSpec{
		Program:              program,
		Args:                 args,
		Cwd:                  options.Cwd,
		Env:                  options.Env,
		Input:                options.Input,
		TimeoutMs:            timeout,
		MaxOutputBytes:       maxBuffer,
		CaptureStdoutAsBytes: true,
		CaptureStderrAsBytes: true,
		Stdio:                options.Stdio,
	}
	result, err := RunProcessSync(spec)
	if err != nil {
		var limitError *SyncOutputLimitError
		if errors.As(err, &limitError) {
			return result.StdoutBytes, &ExecFileSyncError{Code: "ENOBUFS", Err: err}
		}
		return result.StdoutBytes, err
	}
	if result.TimedOut {
		return result.StdoutBytes, &ExecFileSyncError{
			Code:   "ETIMEDOUT",
			Status: result.Code,
			Signal: result.Signal,
			Stdout: result.StdoutBytes,
			Stderr: result.StderrBytes,
		}
	}
	if result.Code != nil && *result.Code != 0 {
		return result.StdoutBytes, &ExecFileSyncError{
			Status: result.Code,
			Signal: result.Signal,
			Stdout: result.StdoutBytes,
			Stderr: result.StderrBytes,
		}
	}
	if result.Signal != "" {
		return result.StdoutBytes, &ExecFileSyncError{
			Signal: result.Signal,
			Stdout: result.StdoutBytes,
			Stderr: result.StderrBytes,
		}
	}
	return result.StdoutBytes, nil
}
