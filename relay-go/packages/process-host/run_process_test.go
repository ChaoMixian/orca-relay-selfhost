package processhost

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const processHostHelperEnv = "PROCESSHOST_HELPER"

func TestProcessHostHelper(t *testing.T) {
	switch os.Getenv(processHostHelperEnv) {
	case "bytes":
		_, _ = os.Stdout.Write([]byte{0, 255, 254, 128, 65})
		_, _ = os.Stderr.Write([]byte{128, 255, 0, 10})
		os.Exit(0)
	case "text-and-stderr-bytes":
		_, _ = os.Stdout.Write([]byte("ok"))
		_, _ = os.Stderr.Write([]byte{0, 255, 128, 10})
		os.Exit(0)
	case "overflow":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte{0}, 1000))
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "barrier-supervisor":
		runBarrierSupervisor()
		return
	}
}

func testExecutable(t *testing.T) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return executable
}

func helperEnv(kind string) map[string]string {
	env := processEnvMap()
	env[processHostHelperEnv] = kind
	return env
}

func helperArgs() []string {
	return []string{"-test.run=TestProcessHostHelper"}
}

func TestProcessByteCapturePreservesInvalidUTF8AndNUL(t *testing.T) {
	spec := ProcessSpec{
		Program:              testExecutable(t),
		Args:                 helperArgs(),
		Env:                  helperEnv("bytes"),
		CaptureStdoutAsBytes: true,
		CaptureStderrAsBytes: true,
	}
	async, err := RunProcess(spec)
	if err != nil {
		t.Fatal(err)
	}
	syncResult, err := RunProcessSync(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range []ProcessResult{async, syncResult} {
		if result.Code == nil || *result.Code != 0 || result.Stdout != "" || result.Stderr != "" || result.OutputTruncated {
			t.Fatalf("result = %+v", result)
		}
		if !bytes.Equal(result.StdoutBytes, []byte{0, 255, 254, 128, 65}) {
			t.Fatalf("stdoutBytes = %v", result.StdoutBytes)
		}
		if !bytes.Equal(result.StderrBytes, []byte{128, 255, 0, 10}) {
			t.Fatalf("stderrBytes = %v", result.StderrBytes)
		}
	}
}

func TestProcessByteCaptureKeepsTextStdoutIndependent(t *testing.T) {
	spec := ProcessSpec{
		Program:              testExecutable(t),
		Args:                 helperArgs(),
		Env:                  helperEnv("text-and-stderr-bytes"),
		CaptureStderrAsBytes: true,
	}
	async, err := RunProcess(spec)
	if err != nil {
		t.Fatal(err)
	}
	syncResult, err := RunProcessSync(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range []ProcessResult{async, syncResult} {
		if result.Code == nil || *result.Code != 0 || result.Stdout != "ok" || result.Stderr != "" || result.OutputTruncated {
			t.Fatalf("result = %+v", result)
		}
		if result.StdoutBytes != nil {
			t.Fatalf("stdoutBytes = %v", result.StdoutBytes)
		}
		if !bytes.Equal(result.StderrBytes, []byte{0, 255, 128, 10}) {
			t.Fatalf("stderrBytes = %v", result.StderrBytes)
		}
	}
}

func TestProcessStopsOverflowingProducerBeforeTimeout(t *testing.T) {
	result, err := RunProcess(ProcessSpec{
		Program:              testExecutable(t),
		Args:                 helperArgs(),
		Env:                  helperEnv("overflow"),
		CaptureStdoutAsBytes: true,
		KillOnOutputLimit:    true,
		MaxOutputBytes:       new(50),
		TerminationBarrier:   &TerminationBarrier{},
		TimeoutMs:            new(10_000),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.OutputTruncated || result.TimedOut || result.Stdout != "" {
		t.Fatalf("result = %+v", result)
	}
	if len(result.StdoutBytes) != 50 {
		t.Fatalf("stdoutBytes length = %d", len(result.StdoutBytes))
	}
	if result.Code != nil && *result.Code == 0 && result.Signal == "" {
		t.Fatalf("producer exited normally: %+v", result)
	}
}

func TestSyncTimeoutKillsTERMIgnoringChild(t *testing.T) {
	if currentPlatform() == "win32" {
		t.Skip("POSIX shell required")
	}
	// Without SIGKILL, spawnSync blocks until the 2s sleep exits and reports no signal.
	result, err := RunProcessSync(ProcessSpec{
		Program:   "/bin/sh",
		Args:      []string{"-c", `trap "" TERM; exec sleep 2`},
		TimeoutMs: new(200),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Code != nil || result.Signal != "SIGKILL" || !result.TimedOut {
		t.Fatalf("result = %+v", result)
	}
}

func TestPosixBarrierKeepsSupervisorAliveForTERMIgnoringDescendant(t *testing.T) {
	if currentPlatform() == "win32" {
		t.Skip("POSIX process groups required")
	}
	result, err := RunProcess(ProcessSpec{
		Program:   testExecutable(t),
		Args:      helperArgs(),
		Env:       helperEnv("barrier-supervisor"),
		TimeoutMs: new(20_000),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Code == nil || *result.Code != 0 || result.TimedOut {
		t.Fatalf("supervisor result = %+v stderr=%s", result, result.Stderr)
	}
	pid := strings.TrimSpace(result.Stdout)
	if _, err := strconv.Atoi(pid); err != nil {
		t.Fatalf("stdout = %q", result.Stdout)
	}
	leaf, err := RunProcess(ProcessSpec{
		Program: "/bin/ps",
		Args:    []string{"-o", "stat=", "-p", pid},
	})
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Code == nil || (*leaf.Code != 0 && *leaf.Code != 1) {
		t.Fatalf("ps code = %v", leaf.Code)
	}
	if leaf.Stderr != "" {
		t.Fatalf("ps stderr = %q", leaf.Stderr)
	}
	stat := strings.TrimSpace(leaf.Stdout)
	if stat != "" && !strings.HasPrefix(stat, "Z") {
		t.Fatalf("leaf state = %q", stat)
	}
}

func runBarrierSupervisor() {
	command := `trap "" TERM; echo $$ >&2; exec >/dev/null 2>&1; exec sleep 30`
	ctx, cancel := context.WithCancel(context.Background())
	result, err := RunProcess(ProcessSpec{
		Program:            "/bin/sh",
		Args:               []string{"-c", command},
		Context:            ctx,
		TerminationBarrier: &TerminationBarrier{WaitForPosixGroup: true},
		OnStderr:           func([]byte) { cancel() },
	})
	if err != nil {
		_, _ = os.Stderr.WriteString(err.Error())
		os.Exit(1)
	}
	_, _ = os.Stdout.WriteString(result.Stderr)
	os.Exit(0)
}
