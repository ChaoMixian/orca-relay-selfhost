package controlflags

// Port of cloud/apps/relay/src/cell/control-flags/cell-flags.ts.

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"sort"
)

// CellFlags mirrors CellFlags. Every switch defaults to off. A newer writer may
// name flags this image lacks, so unknown keys are dropped; a known key with a
// bad value voids the object.
type CellFlags struct {
	ReadinessLocal      bool     `json:"readinessLocal"`
	TicketCheck         string   `json:"ticketCheck"`
	RejectionFence      bool     `json:"rejectionFence"`
	ReadTimeoutMarginMs *int64   `json:"readTimeoutMarginMs,omitempty"`
	AdmitMode           string   `json:"admitMode"`
	IntakePerSec        *float64 `json:"intakePerSec,omitempty"`
	ReserveDryRun       bool     `json:"reserveDryRun"`
	ReregisterInFlight  *int64   `json:"reregisterInFlight,omitempty"`
	PhonePath           string   `json:"phonePath"`
	DeadManTripSlots    *int64   `json:"deadManTripSlots,omitempty"`
}

// CELL_FLAG_DEFAULTS mirrors the TS defaults.
var CELL_FLAG_DEFAULTS = CellFlags{
	ReadinessLocal: false,
	TicketCheck:    "off",
	RejectionFence: true,
	AdmitMode:      "db",
	ReserveDryRun:  false,
	PhonePath:      "db",
}

const (
	READ_TIMEOUT_MARGIN_MIN_MS = 1_000
	READ_TIMEOUT_MARGIN_MAX_MS = 60_000
	CELL_FLAGS_APPLIED_EVENT   = "orca_relay_cell_flags_applied"
)

// DefaultIntakePerSec mirrors defaultIntakePerSec. Until E-pre measures each
// cell's accept rate (S3 §4.2).
func DefaultIntakePerSec(region string) float64 {
	if region == "asia-east2" {
		return 2
	}
	return 5
}

// SupportedCellFlag describes one supported flag for tooling.
type SupportedCellFlag struct {
	Type    string   `json:"type"`
	Values  []string `json:"values,omitempty"`
	Min     *float64 `json:"min,omitempty"`
	Max     *float64 `json:"max,omitempty"`
	Integer bool     `json:"integer,omitempty"`
}

// SupportedCellFlags derives supported flags from the schema so tooling refuses
// values the cell would drop or invalidate before writing. ticketCheck=enforce
// is parsed but never offered.
func SupportedCellFlags() map[string]SupportedCellFlag {
	return map[string]SupportedCellFlag{
		"readinessLocal": {Type: "boolean"},
		"ticketCheck":    {Type: "enum", Values: []string{"off", "shadow"}},
		"rejectionFence": {Type: "boolean"},
		"readTimeoutMarginMs": {
			Type: "number", Min: new(float64(READ_TIMEOUT_MARGIN_MIN_MS)),
			Max: new(float64(READ_TIMEOUT_MARGIN_MAX_MS)), Integer: true,
		},
		"admitMode":     {Type: "enum", Values: []string{"db", "reserve"}},
		"intakePerSec":  {Type: "number", Min: new(float64(0)), Max: new(float64(1_000))},
		"reserveDryRun": {Type: "boolean"},
		"reregisterInFlight": {
			Type: "number", Min: new(float64(1)), Max: new(float64(16)), Integer: true,
		},
		"phonePath":        {Type: "enum", Values: []string{"db", "memory"}},
		"deadManTripSlots": {Type: "number", Min: new(float64(0)), Max: new(float64(64)), Integer: true},
	}
}

// CellFlagObjectName mirrors cellFlagObjectName.
func CellFlagObjectName(cellID string) string {
	return "cells/" + cellID + ".json"
}

// ParsedFlags is one successfully parsed flags object.
type ParsedFlags[Flags any] struct {
	Flags       Flags
	IgnoredKeys []string
}

// ParseFunc parses an object body. nil means the object is void.
type ParseFunc[Flags any] func(body []byte) *ParsedFlags[Flags]

var knownFlagKeys = map[string]struct{}{
	"readinessLocal": {}, "ticketCheck": {}, "rejectionFence": {},
	"readTimeoutMarginMs": {}, "admitMode": {}, "intakePerSec": {},
	"reserveDryRun": {}, "reregisterInFlight": {}, "phonePath": {},
	"deadManTripSlots": {},
}

// CellFlagParser mirrors cellFlagParser. It drops unknown flag keys and voids a
// known key with a bad value; it also requires v:1 and the exact cellId.
func CellFlagParser(cellID string) ParseFunc[CellFlags] {
	return func(body []byte) *ParsedFlags[CellFlags] {
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.UseNumber()
		var object map[string]any
		if err := decoder.Decode(&object); err != nil {
			return nil
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			return nil
		}
		if object == nil {
			return nil
		}
		version, ok := numberValue(object["v"])
		if !ok || version != 1 {
			return nil
		}
		if object["cellId"] != cellID {
			return nil
		}
		flagsRaw, ok := object["flags"].(map[string]any)
		if !ok || flagsRaw == nil {
			return nil
		}
		flags := CELL_FLAG_DEFAULTS
		for key, value := range flagsRaw {
			if _, known := knownFlagKeys[key]; !known {
				continue
			}
			if !applyFlag(&flags, key, value) {
				return nil
			}
		}
		ignored := make([]string, 0)
		for key := range flagsRaw {
			if _, known := knownFlagKeys[key]; !known {
				ignored = append(ignored, key)
			}
		}
		sort.Strings(ignored)
		return &ParsedFlags[CellFlags]{Flags: flags, IgnoredKeys: ignored}
	}
}

func applyFlag(flags *CellFlags, key string, value any) bool {
	switch key {
	case "readinessLocal":
		parsed, ok := value.(bool)
		if !ok {
			return false
		}
		flags.ReadinessLocal = parsed
	case "rejectionFence":
		parsed, ok := value.(bool)
		if !ok {
			return false
		}
		flags.RejectionFence = parsed
	case "reserveDryRun":
		parsed, ok := value.(bool)
		if !ok {
			return false
		}
		flags.ReserveDryRun = parsed
	case "ticketCheck":
		parsed, ok := value.(string)
		if !ok || (parsed != "off" && parsed != "shadow" && parsed != "enforce") {
			return false
		}
		flags.TicketCheck = parsed
	case "admitMode":
		parsed, ok := value.(string)
		if !ok || (parsed != "db" && parsed != "reserve") {
			return false
		}
		flags.AdmitMode = parsed
	case "phonePath":
		parsed, ok := value.(string)
		if !ok || (parsed != "db" && parsed != "memory") {
			return false
		}
		flags.PhonePath = parsed
	case "readTimeoutMarginMs":
		parsed, ok := intValue(value, READ_TIMEOUT_MARGIN_MIN_MS, READ_TIMEOUT_MARGIN_MAX_MS)
		if !ok {
			return false
		}
		flags.ReadTimeoutMarginMs = &parsed
	case "intakePerSec":
		parsed, ok := numberValue(value)
		if !ok || parsed <= 0 || parsed > 1_000 {
			return false
		}
		flags.IntakePerSec = &parsed
	case "reregisterInFlight":
		parsed, ok := intValue(value, 1, 16)
		if !ok {
			return false
		}
		flags.ReregisterInFlight = &parsed
	case "deadManTripSlots":
		parsed, ok := intValue(value, 0, 64)
		if !ok {
			return false
		}
		flags.DeadManTripSlots = &parsed
	default:
		return true
	}
	return true
}

func numberValue(value any) (float64, bool) {
	switch parsed := value.(type) {
	case json.Number:
		number, err := parsed.Float64()
		if err != nil {
			return 0, false
		}
		return number, true
	case float64:
		return parsed, true
	case int64:
		return float64(parsed), true
	}
	return 0, false
}

func intValue(value any, minValue, maxValue int64) (int64, bool) {
	number, ok := numberValue(value)
	if !ok || math.Trunc(number) != number || math.Abs(number) > 1<<53-1 {
		return 0, false
	}
	parsed := int64(number)
	if parsed < minValue || parsed > maxValue {
		return 0, false
	}
	return parsed, true
}
