package observability

// Port of cloud/apps/relay/src/observability/sandbox-tcp-counters.ts.

import (
	"os"
	"strconv"
	"strings"
)

// SandboxTcpCounters is one /proc/net/snmp Tcp sample.
type SandboxTcpCounters struct {
	InSegs      int64 `json:"inSegs"`
	OutSegs     int64 `json:"outSegs"`
	RetransSegs int64 `json:"retransSegs"`
	InErrs      int64 `json:"inErrs"`
	OutRsts     int64 `json:"outRsts"`
	EstabResets int64 `json:"estabResets"`
}

// ParseProcNetSnmpTcp parses the two `Tcp:` lines of /proc/net/snmp: field
// names, then values.
func ParseProcNetSnmpTcp(text string) (SandboxTcpCounters, bool) {
	lines := make([][]string, 0, 2)
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "Tcp:") {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) > 0 {
			lines = append(lines, fields[1:])
		}
	}
	if len(lines) < 2 {
		return SandboxTcpCounters{}, false
	}
	names, values := lines[0], lines[1]
	if len(names) != len(values) {
		return SandboxTcpCounters{}, false
	}
	index := make(map[string]int, len(names))
	for position, name := range names {
		if _, exists := index[name]; !exists {
			index[name] = position
		}
	}
	field := func(name string) (int64, bool) {
		position, ok := index[name]
		if !ok {
			return 0, false
		}
		value, err := strconv.ParseInt(values[position], 10, 64)
		if err != nil || value < 0 {
			return 0, false
		}
		return value, true
	}
	var counters SandboxTcpCounters
	var ok bool
	if counters.InSegs, ok = field("InSegs"); !ok {
		return SandboxTcpCounters{}, false
	}
	if counters.OutSegs, ok = field("OutSegs"); !ok {
		return SandboxTcpCounters{}, false
	}
	if counters.RetransSegs, ok = field("RetransSegs"); !ok {
		return SandboxTcpCounters{}, false
	}
	if counters.InErrs, ok = field("InErrs"); !ok {
		return SandboxTcpCounters{}, false
	}
	if counters.OutRsts, ok = field("OutRsts"); !ok {
		return SandboxTcpCounters{}, false
	}
	if counters.EstabResets, ok = field("EstabResets"); !ok {
		return SandboxTcpCounters{}, false
	}
	return counters, true
}

// ReadSandboxTcpCounters reads and parses one sample. A nil read uses
// /proc/net/snmp.
func ReadSandboxTcpCounters(read func() (string, error)) (SandboxTcpCounters, bool) {
	if read == nil {
		read = func() (string, error) {
			body, err := os.ReadFile("/proc/net/snmp")
			return string(body), err
		}
	}
	text, err := read()
	if err != nil {
		return SandboxTcpCounters{}, false
	}
	return ParseProcNetSnmpTcp(text)
}

// SandboxTcpCounterDeltas reports per-window deltas. A counter that went
// backwards was reset; that window has no honest delta.
func SandboxTcpCounterDeltas(
	previous SandboxTcpCounters,
	current SandboxTcpCounters,
) (map[string]int64, bool) {
	deltas := map[string]int64{
		"tcpInSegsDelta":      current.InSegs - previous.InSegs,
		"tcpOutSegsDelta":     current.OutSegs - previous.OutSegs,
		"tcpRetransSegsDelta": current.RetransSegs - previous.RetransSegs,
		"tcpInErrsDelta":      current.InErrs - previous.InErrs,
		"tcpOutRstsDelta":     current.OutRsts - previous.OutRsts,
		"tcpEstabResetsDelta": current.EstabResets - previous.EstabResets,
	}
	for _, delta := range deltas {
		if delta < 0 {
			return nil, false
		}
	}
	return deltas, true
}
