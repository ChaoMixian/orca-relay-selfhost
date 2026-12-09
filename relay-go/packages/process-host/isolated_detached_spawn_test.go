package processhost

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func waitDetachedEvent(t *testing.T, child *DetachedChild, kind string) DetachedEvent {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case event := <-child.Events():
			if event.Type == kind {
				return event
			}
		case <-deadline:
			t.Fatalf("no %s event", kind)
		}
	}
}

func TestSpawnDetachedHandsNativeSpawnerLibuvShape(t *testing.T) {
	SetIsolatedSpawnPlatformForTests("win32")
	t.Cleanup(func() {
		SetIsolatedSpawner(nil)
		SetIsolatedSpawnPlatformForTests("")
	})
	var onExit func(int)
	var gotFile, gotLine, gotCwd, gotEnv string
	SetIsolatedSpawner(func(file, commandLine, cwd, environmentBlock string, exit func(int)) (IsolatedSpawnResult, error) {
		gotFile, gotLine, gotCwd, gotEnv = file, commandLine, cwd, environmentBlock
		onExit = exit
		return IsolatedSpawnResult{Pid: 42}, nil
	})
	child, err := SpawnDetachedWithoutInheritance(DetachedSpec{
		Program: `C:\Windows\System32\wsl.exe`,
		Args:    []string{"--exec", "/bin/sh", "-c", `echo "hi"`},
		Cwd:     `C:\Users\me`,
		Env:     map[string]string{"WSL_UTF8": "1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	waitDetachedEvent(t, child, "spawn")
	onExit(3)
	if pid, ok := child.Pid(); !ok || pid != 42 {
		t.Fatalf("pid = %d, %v", pid, ok)
	}
	event := waitDetachedEvent(t, child, "exit")
	if event.Code == nil || *event.Code != 3 || event.Signal != "" {
		t.Fatalf("exit = %+v", event)
	}
	if gotFile != `C:\Windows\System32\wsl.exe` {
		t.Fatalf("file = %q", gotFile)
	}
	if gotLine != `C:\Windows\System32\wsl.exe --exec /bin/sh -c "echo \"hi\""` {
		t.Fatalf("line = %q", gotLine)
	}
	if gotCwd != `C:\Users\me` {
		t.Fatalf("cwd = %q", gotCwd)
	}
	if !strings.Contains(gotEnv, "WSL_UTF8=1\x00") {
		t.Fatalf("env block = %q", gotEnv)
	}
}

func TestSpawnDetachedReportsExitsLikeLibuv(t *testing.T) {
	SetIsolatedSpawnPlatformForTests("win32")
	t.Cleanup(func() {
		SetIsolatedSpawner(nil)
		SetIsolatedSpawnPlatformForTests("")
		SetDetachedSignalProcessForTests(nil)
	})
	var exits []func(int)
	nextPid := 100
	SetIsolatedSpawner(func(_, _, _, _ string, onExit func(int)) (IsolatedSpawnResult, error) {
		exits = append(exits, onExit)
		result := IsolatedSpawnResult{Pid: nextPid}
		nextPid++
		return result, nil
	})
	var signaled []struct {
		pid    int
		signal os.Signal
	}
	SetDetachedSignalProcessForTests(func(pid int, signal os.Signal) error {
		signaled = append(signaled, struct {
			pid    int
			signal os.Signal
		}{pid, signal})
		return nil
	})
	stopped, err := SpawnDetachedWithoutInheritance(DetachedSpec{Program: `C:\wsl.exe`})
	if err != nil {
		t.Fatal(err)
	}
	killed, err := SpawnDetachedWithoutInheritance(DetachedSpec{Program: `C:\wsl.exe`})
	if err != nil {
		t.Fatal(err)
	}
	if !killed.Kill(nil) {
		t.Fatal("kill returned false")
	}
	if len(signaled) != 1 || signaled[0].pid != 101 || osSignalName(signaled[0].signal) != "SIGTERM" {
		t.Fatalf("signaled = %+v", signaled)
	}
	exits[0](1)
	exits[1](1)

	stoppedEvent := waitDetachedEvent(t, stopped, "exit")
	if stoppedEvent.Code == nil || *stoppedEvent.Code != 1 || stoppedEvent.Signal != "" {
		t.Fatalf("stopped exit = %+v", stoppedEvent)
	}
	killedEvent := waitDetachedEvent(t, killed, "exit")
	if killedEvent.Code != nil || killedEvent.Signal != "SIGTERM" {
		t.Fatalf("killed exit = %+v", killedEvent)
	}
	if killed.Kill(nil) {
		t.Fatal("second kill returned true")
	}
}

func TestSpawnDetachedRefusesUntrackedKill(t *testing.T) {
	SetIsolatedSpawnPlatformForTests("win32")
	t.Cleanup(func() {
		SetIsolatedSpawner(nil)
		SetIsolatedSpawnPlatformForTests("")
		SetDetachedSignalProcessForTests(nil)
	})
	exitWatchError := 5
	SetIsolatedSpawner(func(_, _, _, _ string, _ func(int)) (IsolatedSpawnResult, error) {
		return IsolatedSpawnResult{Pid: 77, ExitWatchError: &exitWatchError}, nil
	})
	signals := 0
	SetDetachedSignalProcessForTests(func(int, os.Signal) error {
		signals++
		return nil
	})
	child, err := SpawnDetachedWithoutInheritance(DetachedSpec{Program: `C:\wsl.exe`})
	if err != nil {
		t.Fatal(err)
	}
	waitDetachedEvent(t, child, "spawn")
	if pid, _ := child.Pid(); pid != 77 {
		t.Fatalf("pid = %d", pid)
	}
	if child.Kill(nil) {
		t.Fatal("untracked child accepted kill")
	}
	if signals != 0 {
		t.Fatalf("signals = %d", signals)
	}
}

func TestSpawnDetachedReportsNativeSpawnFailure(t *testing.T) {
	SetIsolatedSpawnPlatformForTests("win32")
	t.Cleanup(func() {
		SetIsolatedSpawner(nil)
		SetIsolatedSpawnPlatformForTests("")
	})
	SetIsolatedSpawner(func(_, _, _, _ string, _ func(int)) (IsolatedSpawnResult, error) {
		return IsolatedSpawnResult{}, errors.New("CreateProcessW failed with Win32 error 2")
	})
	child, err := SpawnDetachedWithoutInheritance(DetachedSpec{Program: `C:\missing.exe`})
	if err != nil {
		t.Fatal(err)
	}
	event := waitDetachedEvent(t, child, "error")
	if event.Err == nil || !strings.Contains(event.Err.Error(), "Win32 error 2") {
		t.Fatalf("error = %v", event.Err)
	}
	if _, ok := child.Pid(); ok {
		t.Fatal("failed child has a pid")
	}
}

func TestSpawnDetachedRejectsWSLDistroBeforeSpawning(t *testing.T) {
	SetIsolatedSpawnPlatformForTests("win32")
	t.Cleanup(func() {
		SetIsolatedSpawner(nil)
		SetIsolatedSpawnPlatformForTests("")
	})
	t.Setenv(WSLDistroAllowlistEnv, "allowed-distro")
	called := false
	SetIsolatedSpawner(func(_, _, _, _ string, _ func(int)) (IsolatedSpawnResult, error) {
		called = true
		return IsolatedSpawnResult{Pid: 1}, nil
	})
	_, err := SpawnDetachedWithoutInheritance(DetachedSpec{
		Program: `C:\Windows\System32\wsl.exe`,
		Args:    []string{"-d", "not-allowed-distro", "--exec", "true"},
	})
	if err == nil {
		t.Fatal("expected refusal")
	}
	if called {
		t.Fatal("spawner was called")
	}
}

func TestBuildWindowsEnvironmentBlockIncludesRequiredAndInherited(t *testing.T) {
	block := BuildWindowsEnvironmentBlock(
		map[string]string{"WSL_UTF8": "1", "path": `C:\custom`},
		map[string]string{"SystemRoot": `C:\Windows`, "PATH": `C:\parent`},
	)
	if !strings.HasSuffix(block, "\x00\x00") {
		t.Fatalf("block does not end with double NUL: %q", block)
	}
	if !strings.Contains(block, "WSL_UTF8=1\x00") || !strings.Contains(block, "path=C:\\custom\x00") {
		t.Fatalf("block = %q", block)
	}
	if !strings.Contains(block, "SystemRoot=C:\\Windows\x00") {
		t.Fatalf("required inherited variable missing: %q", block)
	}
}
