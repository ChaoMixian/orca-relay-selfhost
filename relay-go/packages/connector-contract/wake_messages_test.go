package connectorcontract

// Port of cloud/packages/connector-contract/src/wake-messages.test.ts (the
// wake half; the hello schema lives outside this package's wake port).

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWakeOfferIsReadLeniently(t *testing.T) {
	valid := []byte(`{"wakeUrl":"wss://wake.example.test/v1/connector/wake","safetyPollMs":180000}`)
	offer := ParseConnectorHelloWakeOffer(valid)
	if offer == nil || offer.WakeURL != "wss://wake.example.test/v1/connector/wake" || offer.SafetyPollMs != 180_000 {
		t.Fatalf("valid offer = %+v", offer)
	}
	for _, raw := range []string{
		`{"wakeUrl":"ws://wake.example.test/v1/connector/wake","safetyPollMs":180000}`,
		`{"wakeUrl":"wss://wake.example.test","safetyPollMs":1}`,
		`{"wakeUrl":"not a url","safetyPollMs":180000}`,
		`{"future":true}`,
		`null`,
	} {
		if got := ParseConnectorHelloWakeOffer([]byte(raw)); got != nil {
			t.Fatalf("unreadable offer %s was kept: %+v", raw, got)
		}
	}
	// The strict schema itself fails on those.
	for _, raw := range []string{
		`{"wakeUrl":"ws://wake.example.test/v1/connector/wake","safetyPollMs":180000}`,
		`{"wakeUrl":"not a url","safetyPollMs":180000}`,
	} {
		if _, err := ParseConnectorWakeOffer([]byte(raw)); err == nil {
			t.Fatalf("strict offer accepted %s", raw)
		}
	}
}

func TestHostIDShape(t *testing.T) {
	mid := strings.Repeat("A", 16)
	if !IsHostID("user:1:" + mid) {
		t.Fatal("user:1:mid refused")
	}
	if IsHostID("canary:health") {
		t.Fatal("short mid accepted")
	}
	if IsHostID(":" + mid) {
		t.Fatal("empty sub accepted")
	}
	if IsHostID("user:" + strings.Repeat("A", 65)) {
		t.Fatal("long mid accepted")
	}
	if IsHostID("user:" + mid + "!") {
		t.Fatal("mid alphabet accepted !")
	}
	if IsHostID(strings.Repeat("a", 250) + ":" + mid) {
		t.Fatal("host id over 256 chars accepted")
	}
}

func TestAdminRequestStrict(t *testing.T) {
	hosts := []string{"user:1:" + strings.Repeat("A", 16)}
	request, err := ParseConnectorWakeAdminRequest([]byte(`{"hosts":["user:1:` + strings.Repeat("A", 16) + `"]}`))
	if err != nil || len(request.Hosts) != 1 || request.Kind != "" {
		t.Fatalf("plain body = %+v, %v", request, err)
	}
	request, err = ParseConnectorWakeAdminRequest([]byte(`{"hosts":["user:1:` + strings.Repeat("A", 16) + `"],"kind":"shares_changed"}`))
	if err != nil || request.Kind != ConnectorWakeKindSharesChanged {
		t.Fatalf("kind body = %+v, %v", request, err)
	}
	for _, body := range []string{
		`{"hosts":[` + quoted(hosts[0]) + `],"kind":"wake"}`,
		`{"hosts":[` + quoted(hosts[0]) + `],"kind":""}`,
		`{"hosts":[` + quoted(hosts[0]) + `],"kind":null}`,
		`{"hosts":[` + quoted(hosts[0]) + `],"extra":1}`,
		`{"hosts":[]}`,
		`{"hosts":["canary:health"]}`,
		`{"hosts":["user:1:` + strings.Repeat("A", 16) + `","bad"]}`,
		`{"hosts":"user:1:` + strings.Repeat("A", 16) + `"}`,
		`{}`,
		`null`,
	} {
		if _, err := ParseConnectorWakeAdminRequest([]byte(body)); err == nil {
			t.Fatalf("strict parse accepted %s", body)
		}
	}
	many := make([]string, 501)
	for i := range many {
		many[i] = "user:" + strings.Repeat("A", 16)
	}
	raw, _ := json.Marshal(map[string]any{"hosts": many})
	if _, err := ParseConnectorWakeAdminRequest(raw); err == nil {
		t.Fatal("501 hosts accepted")
	}
}

func TestCloseActionsAndFrames(t *testing.T) {
	cases := map[int]ConnectorWakeCloseAction{
		CONNECTOR_WAKE_CLOSE_CODE.BAD_TOKEN:       ConnectorWakeCloseRefreshToken,
		CONNECTOR_WAKE_CLOSE_CODE.COUNTRY_REFUSED: ConnectorWakeCloseUntilHello,
		CONNECTOR_WAKE_CLOSE_CODE.REPLACED:        ConnectorWakeCloseUntilHello,
		CONNECTOR_WAKE_CLOSE_CODE.FRAME_TOO_BIG:   ConnectorWakeCloseUntilHello,
		CONNECTOR_WAKE_CLOSE_CODE.LIMITED:         ConnectorWakeCloseBackoff,
		1006:                                      ConnectorWakeCloseBackoff,
	}
	for code, want := range cases {
		if got := ConnectorWakeCloseActionFor(code); got != want {
			t.Fatalf("code %d action = %s, want %s", code, got, want)
		}
	}
	if ConnectorWakeFrame("") != CONNECTOR_WAKE_FRAME {
		t.Fatal("plain frame")
	}
	if ConnectorWakeFrame(ConnectorWakeKindSharesChanged) != CONNECTOR_SHARES_CHANGED_FRAME {
		t.Fatal("shares frame")
	}
	if CONNECTOR_WAKE_KEEPALIVE_INTERVAL_MS != 25_000 || CONNECTOR_WAKE_MAX_INBOUND_FRAME_BYTES != 1024 || CONNECTOR_WAKE_MAX_HOLD_MS != 5_000 {
		t.Fatal("constant drift")
	}
	if CONNECTOR_WAKE_ADMIN_MAX_HOSTS != 500 || CONNECTOR_WAKE_ADMIN_BODY_MAX_BYTES != 256*1024 {
		t.Fatal("admin constant drift")
	}
	if CONNECTOR_WAKE_ADMIN_PATH != "/__admin/wake" || CONNECTOR_WAKE_PATH != "/v1/connector/wake" {
		t.Fatal("path drift")
	}
}

func TestWakeURL(t *testing.T) {
	cases := map[string]bool{
		"wss://wake.example.test/v1/connector/wake": true,
		"ws://localhost:8790/v1/connector/wake":     true,
		"ws://127.0.0.1:8790/v1/connector/wake":     true,
		"ws://[::1]:8790/v1/connector/wake":         true,
		"ws://wake.example.test/x":                  false,
		"http://localhost/x":                        false,
		"not a url":                                 false,
		"wss://":                                    false,
	}
	for value, want := range cases {
		if got := ValidWakeURL(value); got != want {
			t.Fatalf("ValidWakeURL(%q) = %v, want %v", value, got, want)
		}
	}
	long := "wss://x.test/" + strings.Repeat("a", 2048)
	if ValidWakeURL(long) {
		t.Fatal("over-length URL accepted")
	}
}

func quoted(value string) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}
