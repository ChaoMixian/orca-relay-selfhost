package processhost

import (
	"os"
	"syscall"
	"testing"
)

func TestBarrierVerificationUsesForceOnlyOffWindows(t *testing.T) {
	cases := []struct {
		platform string
		initial  bool
		force    bool
		want     bool
	}{
		{"darwin", true, false, false},
		{"darwin", false, false, false},
		{"darwin", false, true, true},
		{"darwin", true, true, true},
		{"linux", true, false, false},
		{"linux", false, true, true},
		{"win32", true, false, true},
		{"win32", false, true, true},
		{"win32", false, false, false},
	}
	for _, testCase := range cases {
		if got := barrierVerification(testCase.platform, testCase.initial, testCase.force); got != testCase.want {
			t.Fatalf("%s initial=%v force=%v = %v want %v",
				testCase.platform, testCase.initial, testCase.force, got, testCase.want)
		}
	}
}

func TestBarrierCreatesPosixGroupOnlyForSimpleOrWait(t *testing.T) {
	if !barrierCreatesPosixGroup(&TerminationBarrier{}) {
		t.Fatal("simple barrier did not select a POSIX group")
	}
	if !barrierCreatesPosixGroup(&TerminationBarrier{WaitForPosixGroup: true}) {
		t.Fatal("wait-for-posix-group did not select a POSIX group")
	}
	custom := &TerminationBarrier{
		Signal: func(*Child, os.Signal) (bool, error) { return true, nil },
		Force:  func(*Child) (bool, error) { return false, nil },
	}
	if barrierCreatesPosixGroup(custom) {
		t.Fatal("custom barrier selected a POSIX group")
	}
}

func TestGraceBarrierResultTrustsForceOnlyOnPOSIX(t *testing.T) {
	if currentPlatform() == "win32" {
		t.Skip("POSIX barrier verification rule")
	}
	cases := []struct {
		name       string
		initial    bool
		force      bool
		wantKill   bool
		wantReport bool
	}{
		{"initial only", true, false, true, false},
		{"force verified", false, true, false, true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var killed os.Signal
			child := NewChild(123, func(signal os.Signal) error {
				killed = signal
				return nil
			})
			reported := false
			loop := &runLoop{
				spec:                    ProcessSpec{TerminationBarrier: &TerminationBarrier{}},
				capture:                 CaptureHead,
				events:                  make(chan any, 1),
				done:                    make(chan struct{}),
				child:                   child,
				reporter:                NewChildTerminationReporter(func() { reported = true }),
				stdout:                  NewOutputSink(DefaultMaxOutputBytes, CaptureHead),
				stderr:                  NewOutputSink(DefaultMaxOutputBytes, CaptureHead),
				barrierStopping:         true,
				rootExitedBeforeBarrier: true,
				deferredClose:           &exitObservation{code: new(0)},
			}
			loop.handle(graceBarrierResultEvent{initial: testCase.initial, force: testCase.force})
			if loop.barrierTerminationVerified != testCase.force {
				t.Fatalf("verified = %v force = %v", loop.barrierTerminationVerified, testCase.force)
			}
			if testCase.wantKill {
				if killed != syscall.SIGKILL {
					t.Fatalf("root kill = %v", killed)
				}
			} else if killed != nil {
				t.Fatalf("unexpected root kill %v", killed)
			}
			if reported != testCase.wantReport {
				t.Fatalf("reported = %v want %v", reported, testCase.wantReport)
			}
			if loop.err != nil {
				t.Fatalf("unexpected error: %v", loop.err)
			}
			if loop.result.Code == nil || *loop.result.Code != 0 {
				t.Fatalf("result = %+v", loop.result)
			}
		})
	}
}
