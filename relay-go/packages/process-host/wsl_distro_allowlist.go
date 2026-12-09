package processhost

import (
	"fmt"
	"os"
	"strings"
	"sync"
)

const (
	// WSLDistroAllowlistEnv is the internal test-box distro allowlist variable.
	WSLDistroAllowlistEnv = "ORCA_INTERNAL_WSL_DISTRO_ALLOWLIST"
	// WSLDistroNotAllowlistedCode is the error code for a refused distro.
	WSLDistroNotAllowlistedCode = "ORCA_WSL_DISTRO_NOT_ALLOWLISTED"
)

var exemptFlags = map[string]bool{
	"-l": true, "--list": true, "-v": true, "--verbose": true, "-q": true,
	"--quiet": true, "--running": true, "--all": true, "-o": true,
	"--online": true, "--status": true, "--version": true, "--help": true,
}
var distroFlags = map[string]bool{
	"-d": true, "--distribution": true, "--distribution-id": true,
	"-t": true, "--terminate": true, "--unregister": true,
}
var valueFlags = map[string]bool{"-u": true, "--user": true, "--cd": true, "--shell-type": true}
var commandStart = map[string]bool{"--exec": true, "-e": true, "--": true}

// WSLDistroError is returned when the allowlist refuses an exec.
type WSLDistroError struct {
	Reason string
}

func (e *WSLDistroError) Error() string { return "WSL exec refused: " + e.Reason }

// Code reports the stable error code.
func (e *WSLDistroError) Code() string { return WSLDistroNotAllowlistedCode }

var (
	wslAllowlistMu     sync.Mutex
	wslParsedFor       string
	wslParsedAllowlist map[string]bool
	wslAllowlistParsed bool
	wslWarnedMalformed bool
)

// ParseWSLDistroAllowlist parses a comma-separated list. A malformed value
// allows no distro at all and returns nil.
func ParseWSLDistroAllowlist(value string) map[string]bool {
	names := strings.Split(value, ",")
	set := make(map[string]bool)
	for _, name := range names {
		name = strings.TrimSpace(name)
		if !validDistroName(name) {
			return nil
		}
		set[strings.ToLower(name)] = true
	}
	return set
}

func validDistroName(name string) bool {
	if name == "" {
		return false
	}
	for _, char := range name {
		if !(char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' ||
			char >= '0' && char <= '9' || char == '.' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

func isWSLProgram(program string) bool {
	index := strings.LastIndexAny(program, `/\`)
	base := program[index+1:]
	lower := strings.ToLower(base)
	return lower == "wsl" || lower == "wsl.exe"
}

func wslRefusalReason(args []string, allowlist map[string]bool, allowlistUsable bool) string {
	var targets []string
	exemptOnly := true
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if commandStart[arg] || !strings.HasPrefix(arg, "-") {
			exemptOnly = false
			break
		}
		if distroFlags[arg] {
			exemptOnly = false
			name := ""
			if index+1 < len(args) {
				name = args[index+1]
			}
			if arg == "--distribution-id" {
				name = ""
			}
			targets = append(targets, name)
			index++
			continue
		}
		if arg == "--shutdown" {
			return "wsl --shutdown stops every distro"
		}
		if valueFlags[arg] {
			index++
		}
		if !exemptFlags[arg] {
			exemptOnly = false
		}
	}
	if exemptOnly {
		return ""
	}
	if !allowlistUsable {
		return fmt.Sprintf("%s is malformed, so no distro is allowed", WSLDistroAllowlistEnv)
	}
	if len(targets) == 0 {
		return "the call does not name a distro"
	}
	for _, name := range targets {
		if !allowlist[strings.ToLower(name)] {
			return fmt.Sprintf("distro %q is not on the allowlist", name)
		}
	}
	return ""
}

func readWSLAllowlist(value string) (map[string]bool, bool) {
	wslAllowlistMu.Lock()
	defer wslAllowlistMu.Unlock()
	if !wslAllowlistParsed || wslParsedFor != value {
		wslParsedFor = value
		wslParsedAllowlist = ParseWSLDistroAllowlist(value)
		wslAllowlistParsed = true
		if wslParsedAllowlist == nil && !wslWarnedMalformed {
			wslWarnedMalformed = true
			fmt.Fprintf(os.Stderr, "[process-host] %s is malformed; refusing every WSL distro exec\n", WSLDistroAllowlistEnv)
		}
	}
	return wslParsedAllowlist, wslParsedAllowlist != nil
}

// AssertWSLDistroAllowed throws before a wsl.exe call reaches a distro the
// allowlist excludes. An unset variable returns at once.
func AssertWSLDistroAllowed(program string, args []string) error {
	value, ok := os.LookupEnv(WSLDistroAllowlistEnv)
	if !ok {
		return nil
	}
	return assertWSLDistroAllowedWithAllowlist(program, args, value)
}

// AssertWSLDistroAllowedString accepts a Windows command line; node-pty does too.
func AssertWSLDistroAllowedString(program string, args string) error {
	value, ok := os.LookupEnv(WSLDistroAllowlistEnv)
	if !ok {
		return nil
	}
	return assertWSLDistroAllowedWithAllowlist(program, strings.Fields(args), value)
}

func assertWSLDistroAllowedWithAllowlist(program string, args []string, value string) error {
	if !isWSLProgram(program) {
		return nil
	}
	allowlist, usable := readWSLAllowlist(value)
	if reason := wslRefusalReason(args, allowlist, usable); reason != "" {
		return &WSLDistroError{Reason: reason}
	}
	return nil
}
