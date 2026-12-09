package processhost

import (
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

type fakeTaskkill struct {
	pid      int
	mu       sync.Mutex
	closeFns []func(int)
	errFns   []func(error)
	killed   int
}

func (f *fakeTaskkill) Pid() int { return f.pid }
func (f *fakeTaskkill) Kill() error {
	f.mu.Lock()
	f.killed++
	f.mu.Unlock()
	return nil
}
func (f *fakeTaskkill) OnClose(listener func(int)) {
	f.mu.Lock()
	f.closeFns = append(f.closeFns, listener)
	f.mu.Unlock()
}
func (f *fakeTaskkill) OnError(listener func(error)) {
	f.mu.Lock()
	f.errFns = append(f.errFns, listener)
	f.mu.Unlock()
}
func (f *fakeTaskkill) EmitClose(code int) {
	f.mu.Lock()
	listeners := append([]func(int){}, f.closeFns...)
	f.mu.Unlock()
	for _, listener := range listeners {
		listener(code)
	}
}
func (f *fakeTaskkill) EmitError(err error) {
	f.mu.Lock()
	listeners := append([]func(error){}, f.errFns...)
	f.mu.Unlock()
	for _, listener := range listeners {
		listener(err)
	}
}

func testChild(pid int) *Child {
	return NewChild(pid, func(os.Signal) error { return nil })
}

func waitVerdict(t *testing.T, kill *WindowsTreeKill) SettledWindowsTreeKillVerdict {
	t.Helper()
	select {
	case <-kill.Settled():
		return SettledWindowsTreeKillVerdict(kill.Verdict())
	case <-time.After(2 * time.Second):
		t.Fatal("tree kill did not settle")
		return ""
	}
}

func TestWindowsTreeKillReportsExitedOnlyAfterTaskkillSucceeds(t *testing.T) {
	t.Cleanup(func() { SetWindowsTaskkillLauncherForTests(nil) })
	fake := &fakeTaskkill{pid: 900}
	SetWindowsTaskkillLauncherForTests(func(rootPid int) (TaskkillProcess, error) {
		if rootPid != 1234 {
			t.Fatalf("rootPid = %d", rootPid)
		}
		return fake, nil
	})
	killRootCalls := 0
	child := testChild(1234)
	kill := StartWindowsTreeKill(child, 1234, func() { killRootCalls++ })
	if kill.Verdict() != WindowsTreeKillLive {
		t.Fatalf("verdict = %s", kill.Verdict())
	}
	fake.EmitClose(0)
	if verdict := waitVerdict(t, kill); verdict != WindowsTreeKillSettledExited {
		t.Fatalf("verdict = %s", verdict)
	}
	if killRootCalls != 0 {
		t.Fatalf("killRoot calls = %d", killRootCalls)
	}
}

func TestWindowsTreeKillKeepsOneTaskkillAndLetsLaterRequestsJoin(t *testing.T) {
	t.Cleanup(func() { SetWindowsTaskkillLauncherForTests(nil) })
	launches := 0
	var fake *fakeTaskkill
	SetWindowsTaskkillLauncherForTests(func(int) (TaskkillProcess, error) {
		launches++
		fake = &fakeTaskkill{pid: 900}
		return fake, nil
	})
	child := testChild(1234)
	first := StartWindowsTreeKill(child, 1234, func() {})
	if WaitForWindowsTreeKill(first, 10) {
		t.Fatal("wait succeeded before taskkill")
	}
	if first.Verdict() != WindowsTreeKillLive {
		t.Fatalf("verdict = %s", first.Verdict())
	}
	if InFlightWindowsTreeKill(child) == nil {
		t.Fatal("in-flight kill missing")
	}
	if joined := StartWindowsTreeKill(child, 1234, func() {}); joined != first {
		t.Fatal("second request did not join")
	}
	if launches != 1 {
		t.Fatalf("launches = %d", launches)
	}
	fake.EmitClose(0)
	if !WaitForWindowsTreeKill(first, 1000) {
		t.Fatal("joined wait failed")
	}
	if InFlightWindowsTreeKill(child) != nil {
		t.Fatal("settled kill still in flight")
	}
	if StartWindowsTreeKill(child, 1234, func() {}) != first {
		t.Fatal("settled exited kill was not reused")
	}
	if launches != 1 {
		t.Fatalf("launches = %d", launches)
	}
}

func TestWindowsTreeKillUnverifiableAllowsRetry(t *testing.T) {
	cases := []struct {
		name string
		fail func(*fakeTaskkill)
	}{
		{"failed taskkill", func(fake *fakeTaskkill) { fake.EmitClose(128) }},
		{"taskkill that cannot start", func(fake *fakeTaskkill) { fake.EmitError(errors.New("spawn EPERM")) }},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Cleanup(func() { SetWindowsTaskkillLauncherForTests(nil) })
			launches := 0
			fakes := make([]*fakeTaskkill, 0, 2)
			SetWindowsTaskkillLauncherForTests(func(int) (TaskkillProcess, error) {
				launches++
				fake := &fakeTaskkill{pid: 900}
				fakes = append(fakes, fake)
				return fake, nil
			})
			killRootCalls := 0
			child := testChild(1234)
			kill := StartWindowsTreeKill(child, 1234, func() { killRootCalls++ })
			testCase.fail(fakes[0])
			if verdict := waitVerdict(t, kill); verdict != WindowsTreeKillSettledUnverifiable {
				t.Fatalf("verdict = %s", verdict)
			}
			if killRootCalls != 1 {
				t.Fatalf("killRoot calls = %d", killRootCalls)
			}
			if TrackedWindowsTreeKill(child) != nil {
				t.Fatal("unverifiable kill still tracked")
			}
			retry := StartWindowsTreeKill(child, 1234, func() {})
			if retry == kill {
				t.Fatal("retry reused unverifiable kill")
			}
			if launches != 2 {
				t.Fatalf("launches = %d", launches)
			}
		})
	}
}

func TestWindowsTreeKillReportsLaunchThrowAsUnverifiable(t *testing.T) {
	t.Cleanup(func() { SetWindowsTaskkillLauncherForTests(nil) })
	SetWindowsTaskkillLauncherForTests(func(int) (TaskkillProcess, error) {
		return nil, errors.New("spawn failed")
	})
	killRootCalls := 0
	kill := StartWindowsTreeKill(testChild(1234), 1234, func() { killRootCalls++ })
	if verdict := waitVerdict(t, kill); verdict != WindowsTreeKillSettledUnverifiable {
		t.Fatalf("verdict = %s", verdict)
	}
	if WaitForWindowsTreeKill(kill, 100) {
		t.Fatal("failed launch waited successfully")
	}
	if killRootCalls != 1 {
		t.Fatalf("killRoot calls = %d", killRootCalls)
	}
}

func TestWindowsTreeKillAbandonsAtDeadline(t *testing.T) {
	t.Cleanup(func() {
		SetWindowsTaskkillLauncherForTests(nil)
		SetWindowsTaskkillTimingForTests(0, 0)
	})
	SetWindowsTaskkillTimingForTests(50, 1000)
	fake := &fakeTaskkill{pid: 900}
	SetWindowsTaskkillLauncherForTests(func(int) (TaskkillProcess, error) { return fake, nil })
	killRootCalls := 0
	kill := StartWindowsTreeKill(testChild(1234), 1234, func() { killRootCalls++ })
	if verdict := waitVerdict(t, kill); verdict != WindowsTreeKillSettledUnverifiable {
		t.Fatalf("verdict = %s", verdict)
	}
	if fake.killed != 1 {
		t.Fatalf("taskkill killed = %d", fake.killed)
	}
	if killRootCalls != 1 {
		t.Fatalf("killRoot calls = %d", killRootCalls)
	}
	fake.EmitClose(0)
	if kill.Verdict() != WindowsTreeKillUnverifiable {
		t.Fatalf("late close changed verdict to %s", kill.Verdict())
	}
}

func TestWindowsTreeKillAcceptsLateSuccessAfterRootExit(t *testing.T) {
	t.Cleanup(func() {
		SetWindowsTaskkillLauncherForTests(nil)
		SetWindowsTaskkillTimingForTests(0, 0)
	})
	SetWindowsTaskkillTimingForTests(5000, 5000)
	fake := &fakeTaskkill{pid: 900}
	SetWindowsTaskkillLauncherForTests(func(int) (TaskkillProcess, error) { return fake, nil })
	child := testChild(1234)
	kill := StartWindowsTreeKill(child, 1234, func() {})
	child.MarkExited(new(1), "")
	fake.EmitClose(0)
	if verdict := waitVerdict(t, kill); verdict != WindowsTreeKillSettledExited {
		t.Fatalf("verdict = %s", verdict)
	}
}

func TestWindowsTreeKillAbandonsAfterRootExitWindow(t *testing.T) {
	t.Cleanup(func() {
		SetWindowsTaskkillLauncherForTests(nil)
		SetWindowsTaskkillTimingForTests(0, 0)
	})
	SetWindowsTaskkillTimingForTests(5000, 40)
	fake := &fakeTaskkill{pid: 900}
	SetWindowsTaskkillLauncherForTests(func(int) (TaskkillProcess, error) { return fake, nil })
	child := testChild(1234)
	kill := StartWindowsTreeKill(child, 1234, func() {})
	child.MarkExited(new(0), "")
	if verdict := waitVerdict(t, kill); verdict != WindowsTreeKillSettledUnverifiable {
		t.Fatalf("verdict = %s", verdict)
	}
	if fake.killed != 1 {
		t.Fatalf("taskkill killed = %d", fake.killed)
	}
}

func TestWindowsTreeKillIsOwnedByChildHandle(t *testing.T) {
	t.Cleanup(func() { SetWindowsTaskkillLauncherForTests(nil) })
	var fake *fakeTaskkill
	SetWindowsTaskkillLauncherForTests(func(int) (TaskkillProcess, error) {
		fake = &fakeTaskkill{pid: 900}
		return fake, nil
	})
	child := testChild(1234)
	first := StartWindowsTreeKill(child, 1234, func() {})
	if got := WindowsTreeKillFor(child); got != first {
		t.Fatal("tree kill is not owned by the child handle")
	}
	fake.EmitClose(128)
	if verdict := waitVerdict(t, first); verdict != WindowsTreeKillSettledUnverifiable {
		t.Fatalf("verdict = %s", verdict)
	}
	if TrackedWindowsTreeKill(child) != nil {
		t.Fatal("unverifiable kill still tracked")
	}
	if got := WindowsTreeKillFor(child); got != first {
		t.Fatal("failure dropped the handle-owned kill")
	}
	retry := StartWindowsTreeKill(child, 1234, func() {})
	if retry == first {
		t.Fatal("retry reused unverifiable kill")
	}
	if got := WindowsTreeKillFor(child); got != retry {
		t.Fatal("retry was not stored on the child handle")
	}
}

func TestWindowsTreeKillNeverJoinsReusedPid(t *testing.T) {
	t.Cleanup(func() { SetWindowsTaskkillLauncherForTests(nil) })
	launches := 0
	SetWindowsTaskkillLauncherForTests(func(int) (TaskkillProcess, error) {
		launches++
		return &fakeTaskkill{pid: 900}, nil
	})
	StartWindowsTreeKill(testChild(1234), 1234, func() {})
	StartWindowsTreeKill(testChild(1234), 1234, func() {})
	if launches != 2 {
		t.Fatalf("launches = %d", launches)
	}
}
