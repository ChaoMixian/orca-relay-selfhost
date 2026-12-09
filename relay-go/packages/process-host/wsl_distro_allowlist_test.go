package processhost

import (
	"strings"
	"testing"
)

const testWSL = `C:\Windows\System32\wsl.exe`

func wslRefusal(program string, args []string) error {
	return AssertWSLDistroAllowed(program, args)
}

func TestWSLAllowlistLetsAllowlistedFormsThrough(t *testing.T) {
	t.Setenv(WSLDistroAllowlistEnv, "orca-test-a, Orca-Test-B")
	allowed := [][]string{
		{"-d", "orca-test-a", "--exec", "sh", "-c", "echo -d Ubuntu"},
		{"--distribution", "ORCA-TEST-B", "-u", "root", "--cd", "~", "--exec", "id"},
		{"-t", "orca-test-a"},
		{"--terminate", "orca-test-b"},
		{"--unregister", "orca-test-a"},
	}
	for _, args := range allowed {
		if err := wslRefusal(testWSL, args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if err := wslRefusal("wsl", []string{"-d", "orca-test-a"}); err != nil {
		t.Fatalf("bare wsl: %v", err)
	}
}

func TestWSLAllowlistRefusesOtherForms(t *testing.T) {
	t.Setenv(WSLDistroAllowlistEnv, "orca-test-a")
	refused := [][]string{
		{"-d", "Ubuntu", "--exec", "sh"},
		{"-d", "orca-test-a", "-d", "Ubuntu"},
		{"-t", "Ubuntu"},
		{"--unregister", "Ubuntu"},
		{"--distribution-id", "{11111111-2222-3333-4444-555555555555}"},
		{"--exec", "sh"},
		{"ls"},
		{"-l", "-d"},
		{"--shutdown"},
		{"-d", "orca-test-a", "--shutdown"},
	}
	for _, args := range refused {
		err := wslRefusal(testWSL, args)
		if err == nil {
			t.Fatalf("%v was allowed", args)
		}
		if !IsWSLDistroError(err) {
			t.Fatalf("%v: wrong error %v", args, err)
		}
	}
	if wslRefusal(`C:\WINDOWS\SYSTEM32\WSL.EXE`, []string{"-d", "Ubuntu"}) == nil {
		t.Fatal("uppercase WSL path allowed")
	}
	if wslRefusal("/usr/bin/wsl", []string{"-d", "Ubuntu"}) == nil {
		t.Fatal("posix wsl path allowed")
	}
	if err := wslRefusal("wslconfig.exe", []string{"/l"}); err != nil {
		t.Fatalf("wslconfig refused: %v", err)
	}
	if err := wslRefusal("git", []string{"-d", "Ubuntu"}); err != nil {
		t.Fatalf("git refused: %v", err)
	}
}

func TestWSLAllowlistStopsAtFirstPositional(t *testing.T) {
	t.Setenv(WSLDistroAllowlistEnv, "orca-test-a")
	refused := [][]string{
		{"ls", "-d", "orca-test-a"},
		{"-u", "root", "ls", "-d", "orca-test-a"},
		{"--cd", "/tmp", "sh", "-c", "true", "-d", "orca-test-a"},
	}
	for _, args := range refused {
		if wslRefusal(testWSL, args) == nil {
			t.Fatalf("%v was allowed", args)
		}
	}
	if err := wslRefusal(testWSL, []string{"-d", "orca-test-a", "ls", "-d", "Ubuntu"}); err != nil {
		t.Fatalf("guest argv affected allowlist: %v", err)
	}
}

func TestWSLAllowlistMalformedFailsClosed(t *testing.T) {
	for _, value := range []string{"", " ", "orca-test-a,", "orca test", "a;b"} {
		if parsed := ParseWSLDistroAllowlist(value); parsed != nil {
			t.Fatalf("%q parsed as %v", value, parsed)
		}
	}
	t.Setenv(WSLDistroAllowlistEnv, "orca-test-a,,")
	if wslRefusal(testWSL, []string{"-d", "orca-test-a"}) == nil {
		t.Fatal("malformed allowlist allowed a distro")
	}
	if wslRefusal(testWSL, []string{"-d", "Ubuntu"}) == nil {
		t.Fatal("malformed allowlist allowed another distro")
	}
	if err := wslRefusal(testWSL, []string{"-l", "-v"}); err != nil {
		t.Fatalf("exempt form refused: %v", err)
	}
	t.Setenv(WSLDistroAllowlistEnv, "")
	if wslRefusal(testWSL, []string{"-d", "orca-test-a"}) == nil {
		t.Fatal("empty allowlist allowed a distro")
	}
}

func TestWSLAllowlistRefusesBeforeEveryEntryPoint(t *testing.T) {
	t.Setenv(WSLDistroAllowlistEnv, "orca-test-a")
	spec := ProcessSpec{Program: testWSL, Args: []string{"-d", "Ubuntu", "--exec", "true"}}
	if _, err := ResolveSpawn(spec, "win32"); err == nil || !strings.Contains(err.Error(), "not on the allowlist") {
		t.Fatalf("ResolveSpawn: %v", err)
	}
	if _, err := SpawnProcess(spec); err == nil || !strings.Contains(err.Error(), "not on the allowlist") {
		t.Fatalf("SpawnProcess: %v", err)
	}
	if _, err := RunProcessSync(spec); err == nil || !strings.Contains(err.Error(), "not on the allowlist") {
		t.Fatalf("RunProcessSync: %v", err)
	}
	if _, err := RunProcess(spec); err == nil || !IsWSLDistroError(err) {
		t.Fatalf("RunProcess: %v", err)
	}
}
