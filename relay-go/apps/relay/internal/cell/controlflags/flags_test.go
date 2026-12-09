package controlflags

import (
	"encoding/json"
	"testing"
)

func TestCellFlagParserDefaultsAndUnknownKeys(t *testing.T) {
	parse := CellFlagParser("cell-a")
	parsed := parse([]byte(`{"v":1,"cellId":"cell-a","flags":{"future":true,"ticketCheck":"shadow"}}`))
	if parsed == nil {
		t.Fatal("expected parsed flags")
	}
	if parsed.Flags.TicketCheck != "shadow" {
		t.Fatalf("ticketCheck = %q", parsed.Flags.TicketCheck)
	}
	if !parsed.Flags.RejectionFence || parsed.Flags.AdmitMode != "db" || parsed.Flags.PhonePath != "db" {
		t.Fatalf("defaults not applied: %+v", parsed.Flags)
	}
	if len(parsed.IgnoredKeys) != 1 || parsed.IgnoredKeys[0] != "future" {
		t.Fatalf("ignoredKeys = %v", parsed.IgnoredKeys)
	}
}

func TestCellFlagParserVoidsBadKnownValueAndWrongIdentity(t *testing.T) {
	parse := CellFlagParser("cell-a")
	cases := []string{
		`{"v":2,"cellId":"cell-a","flags":{}}`,
		`{"v":1,"cellId":"cell-b","flags":{}}`,
		`{"v":1,"cellId":"cell-a","flags":{"readTimeoutMarginMs":999}}`,
		`{"v":1,"cellId":"cell-a","flags":{"readTimeoutMarginMs":60001}}`,
		`{"v":1,"cellId":"cell-a","flags":{"readTimeoutMarginMs":1500.5}}`,
		`{"v":1,"cellId":"cell-a","flags":{"intakePerSec":0}}`,
		`{"v":1,"cellId":"cell-a","flags":{"reregisterInFlight":17}}`,
		`{"v":1,"cellId":"cell-a","flags":{"deadManTripSlots":65}}`,
		`{"v":1,"cellId":"cell-a","flags":{"admitMode":"memory"}}`,
		`{"v":1,"cellId":"cell-a"}`,
	}
	for _, body := range cases {
		if parsed := parse([]byte(body)); parsed != nil {
			t.Fatalf("expected void for %s, got %+v", body, parsed)
		}
	}
}

func TestCellFlagParserOptionalNumbers(t *testing.T) {
	parse := CellFlagParser("cell-a")
	parsed := parse([]byte(`{"v":1,"cellId":"cell-a","flags":{"readTimeoutMarginMs":1000,"intakePerSec":2.5,"reregisterInFlight":1,"deadManTripSlots":0,"phonePath":"memory","admitMode":"reserve"}}`))
	if parsed == nil {
		t.Fatal("expected parsed flags")
	}
	if parsed.Flags.ReadTimeoutMarginMs == nil || *parsed.Flags.ReadTimeoutMarginMs != 1000 {
		t.Fatalf("readTimeoutMarginMs = %v", parsed.Flags.ReadTimeoutMarginMs)
	}
	if parsed.Flags.IntakePerSec == nil || *parsed.Flags.IntakePerSec != 2.5 {
		t.Fatalf("intakePerSec = %v", parsed.Flags.IntakePerSec)
	}
	if parsed.Flags.DeadManTripSlots == nil || *parsed.Flags.DeadManTripSlots != 0 {
		t.Fatalf("deadManTripSlots = %v", parsed.Flags.DeadManTripSlots)
	}
	if parsed.Flags.PhonePath != "memory" || parsed.Flags.AdmitMode != "reserve" {
		t.Fatalf("flags = %+v", parsed.Flags)
	}
}

func TestDefaultIntakePerSecAndSupportedFlags(t *testing.T) {
	if DefaultIntakePerSec("asia-east2") != 2 || DefaultIntakePerSec("us-central1") != 5 || DefaultIntakePerSec("") != 5 {
		t.Fatal("default intake per sec mismatch")
	}
	supported := SupportedCellFlags()
	if values := supported["ticketCheck"].Values; len(values) != 2 || values[1] != "shadow" {
		t.Fatalf("ticketCheck values = %v", values)
	}
	if !supported["readTimeoutMarginMs"].Integer || *supported["readTimeoutMarginMs"].Min != 1000 {
		t.Fatalf("readTimeoutMarginMs metadata = %+v", supported["readTimeoutMarginMs"])
	}
	if CellFlagObjectName("cell-a") != "cells/cell-a.json" {
		t.Fatal("object name mismatch")
	}
}

func TestSupportedCellFlagsJSONShape(t *testing.T) {
	encoded, err := json.Marshal(map[string]SupportedCellFlag{
		"boolean":    {Type: "boolean"},
		"enum":       {Type: "enum", Values: []string{"off", "shadow"}},
		"integer":    {Type: "number", Min: new(float64(1000)), Max: new(float64(60_000)), Integer: true},
		"fractional": {Type: "number", Min: new(float64(0)), Max: new(float64(1_000))},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"boolean":{"type":"boolean"},"enum":{"type":"enum","values":["off","shadow"]},"fractional":{"type":"number","min":0,"max":1000},"integer":{"type":"number","min":1000,"max":60000,"integer":true}}`
	if string(encoded) != want {
		t.Fatalf("encoded = %s", encoded)
	}
}
