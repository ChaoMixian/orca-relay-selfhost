// Port of cloud/apps/relay/src/edge-relay-control.ts: runtime control of the
// relay edge on the director (director/edge.json), read by the shared flag
// channel, so a rollout step or rollback needs no director deploy.

package edge

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/controlflags"
)

// EdgeControlMode mirrors EdgeControlMode.
type EdgeControlMode string

const (
	// EdgeControlModeOn: hosts in the cohort move to the edge.
	EdgeControlModeOn EdgeControlMode = "on"
	// EdgeControlModeOff: no host is in the cohort; hosts on the edge leave
	// normally (export, place, fence) and the evacuation sweep drains them.
	EdgeControlModeOff EdgeControlMode = "off"
	// EdgeControlModeDown: as off, and the edge is known dead, so a leaving
	// host's export is skipped at once (EdgeAssignments.LeaveEdge).
	EdgeControlModeDown EdgeControlMode = "down"
)

// EdgeControlFlags mirrors EdgeControlFlags.
type EdgeControlFlags struct {
	Mode EdgeControlMode `json:"mode"`
	// Replaces the env rollout percent when present (1‰ steps).
	RolloutPermille *int64 `json:"rolloutPermille,omitempty"`
	// Highest rollout (permille) ever applied. Present: a host above it (and
	// above the current rollout, and on no allow or deny list) cannot have a
	// row on the edge (MayBeOnEdge). Absent: every host's ask reads it.
	LeaveCeilingPermille *int64 `json:"leaveCeilingPermille,omitempty"`
}

// EDGE_CONTROL_DEFAULTS mirrors the constant.
var EDGE_CONTROL_DEFAULTS = EdgeControlFlags{Mode: EdgeControlModeOn}

const (
	// EDGE_CONTROL_OBJECT_NAME mirrors the constant.
	EDGE_CONTROL_OBJECT_NAME = "director/edge.json"
	// EDGE_CONTROL_APPLIED_EVENT mirrors the constant.
	EDGE_CONTROL_APPLIED_EVENT = "orca_relay_edge_control_applied"
)

// EdgeControlParseResult is one parsed control object.
type EdgeControlParseResult struct {
	Flags       EdgeControlFlags
	IgnoredKeys []string
}

var knownFlagKeys = map[string]struct{}{
	"mode":                 {},
	"rolloutPermille":      {},
	"leaveCeilingPermille": {},
}

var edgeControlModes = map[string]struct{}{
	"on":   {},
	"off":  {},
	"down": {},
}

// ParseEdgeControl mirrors parseEdgeControl. Unknown keys (a newer writer's,
// or a typo) are dropped and reported; a known key with a bad value voids the
// whole object, so the last applied flags stay. The bool is false for a void
// object (the TypeScript null).
func ParseEdgeControl(body any) (EdgeControlParseResult, bool) {
	root, ok := body.(map[string]any)
	if !ok || root == nil {
		return EdgeControlParseResult{}, false
	}
	version, ok := numberValue(root["v"])
	if !ok || version != 1 || root["v"] == nil {
		return EdgeControlParseResult{}, false
	}
	rawFlags, present := root["flags"]
	if !present {
		return EdgeControlParseResult{}, false
	}
	flagsObject, ok := rawFlags.(map[string]any)
	if !ok || flagsObject == nil {
		return EdgeControlParseResult{}, false
	}
	flags := EdgeControlFlags{Mode: EDGE_CONTROL_DEFAULTS.Mode}
	if modeValue, present := flagsObject["mode"]; present {
		mode, ok := modeValue.(string)
		if !ok {
			return EdgeControlParseResult{}, false
		}
		if _, valid := edgeControlModes[mode]; !valid {
			return EdgeControlParseResult{}, false
		}
		flags.Mode = EdgeControlMode(mode)
	}
	if value, present := flagsObject["rolloutPermille"]; present {
		parsed, ok := controlPermille(value)
		if !ok {
			return EdgeControlParseResult{}, false
		}
		flags.RolloutPermille = &parsed
	}
	if value, present := flagsObject["leaveCeilingPermille"]; present {
		parsed, ok := controlPermille(value)
		if !ok {
			return EdgeControlParseResult{}, false
		}
		flags.LeaveCeilingPermille = &parsed
	}
	if flags.LeaveCeilingPermille != nil && flags.RolloutPermille != nil &&
		*flags.LeaveCeilingPermille < *flags.RolloutPermille {
		return EdgeControlParseResult{}, false
	}
	ignored := make([]string, 0)
	for key := range flagsObject {
		if _, known := knownFlagKeys[key]; !known {
			ignored = append(ignored, key)
		}
	}
	sort.Strings(ignored)
	return EdgeControlParseResult{Flags: flags, IgnoredKeys: ignored}, true
}

func controlPermille(value any) (int64, bool) {
	parsed, ok := numberValue(value)
	if !ok || parsed != float64(int64(parsed)) {
		return 0, false
	}
	integer := int64(parsed)
	if integer < 0 || integer > 1_000 {
		return 0, false
	}
	return integer, true
}

func numberValue(value any) (float64, bool) {
	switch typed := value.(type) {
	case float64:
		return typed, true
	case float32:
		return float64(typed), true
	case int:
		return float64(typed), true
	case int64:
		return float64(typed), true
	case json.Number:
		parsed, err := typed.Float64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

// ParseEdgeControlJSON is ParseEdgeControl for the control flag channel's
// ParseFunc, which receives the object body.
func ParseEdgeControlJSON(body []byte) *controlflags.ParsedFlags[EdgeControlFlags] {
	var decoded any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil
	}
	parsed, ok := ParseEdgeControl(decoded)
	if !ok {
		return nil
	}
	return &controlflags.ParsedFlags[EdgeControlFlags]{Flags: parsed.Flags, IgnoredKeys: parsed.IgnoredKeys}
}

// EdgeControl is the applied runtime control.
type EdgeControl struct {
	channel   *controlflags.ControlFlagChannel[EdgeControlFlags]
	listeners []func()
}

// StartEdgeControlInput mirrors startEdgeControl's input.
type StartEdgeControlInput struct {
	HTTPClient *http.Client
	Random     func() float64
	PollMs     int64
	AutoStart  *bool
}

// StartEdgeControl mirrors startEdgeControl. Boot uses the defaults (mode on,
// the env rollout percent); a failed read keeps the last applied flags.
func StartEdgeControl(input StartEdgeControlInput) *EdgeControl {
	control := &EdgeControl{}
	control.channel = controlflags.StartControlFlagChannel(controlflags.ControlFlagChannelInput[EdgeControlFlags]{
		ObjectName:   EDGE_CONTROL_OBJECT_NAME,
		Defaults:     EDGE_CONTROL_DEFAULTS,
		Parse:        ParseEdgeControlJSON,
		AppliedEvent: EDGE_CONTROL_APPLIED_EVENT,
		OnApplied: func(controlflags.AppliedControlFlags[EdgeControlFlags]) {
			for _, listener := range control.listeners {
				listener()
			}
		},
		HTTPClient: input.HTTPClient,
		Random:     input.Random,
		PollMs:     input.PollMs,
		AutoStart:  input.AutoStart,
	})
	return control
}

// Flags returns the flags applied now; callers read this on every decision,
// never caching it.
func (c *EdgeControl) Flags() EdgeControlFlags {
	if c == nil || c.channel == nil {
		return EDGE_CONTROL_DEFAULTS
	}
	return c.channel.Applied().Flags
}

// OnChange registers a listener called after each newly applied generation.
func (c *EdgeControl) OnChange(listener func()) {
	if c == nil {
		return
	}
	c.listeners = append(c.listeners, listener)
}

// Poll reads the control object once.
func (c *EdgeControl) Poll(ctx context.Context) error {
	if c == nil || c.channel == nil {
		return nil
	}
	return c.channel.Poll(ctx)
}

// Stop stops the channel's polling.
func (c *EdgeControl) Stop() {
	if c == nil || c.channel == nil {
		return
	}
	c.channel.Stop()
}

// EdgeRolloutPermille mirrors edgeRolloutPermille: the applied flag, else the
// env percent.
func EdgeRolloutPermille(rolloutPercent int64, flags EdgeControlFlags) int64 {
	if flags.RolloutPermille != nil {
		return *flags.RolloutPermille
	}
	return rolloutPercent * 10
}

func edgeRolloutPermille(rolloutPercent int64, flags EdgeControlFlags) int64 {
	return EdgeRolloutPermille(rolloutPercent, flags)
}
