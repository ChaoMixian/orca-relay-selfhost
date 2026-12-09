package processhost

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLookupExecutableRequiresExecuteBit(t *testing.T) {
	if currentPlatform() == "win32" {
		t.Skip("Windows has no execute permission bit")
	}
	directory := t.TempDir()
	program := "processhost-exec-bit-probe"
	candidate := filepath.Join(directory, program)
	if err := os.WriteFile(candidate, []byte("#!/bin/sh\nexit 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"PATH": directory}
	if got := lookupExecutable(program, env); got != program {
		t.Fatalf("non-executable candidate resolved to %q", got)
	}
	if err := os.Chmod(candidate, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := lookupExecutable(program, env); got != candidate {
		t.Fatalf("executable candidate resolved to %q want %q", got, candidate)
	}
}
