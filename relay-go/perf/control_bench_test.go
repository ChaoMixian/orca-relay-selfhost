package perf

// Benchmarks for the control-channel JSON hot path. Parsing uses the real
// packages/relay-contract schemas; the dispatch shim mirrors
// apps/relay/internal/connections/host_control.go:610-652 and the payload
// stripping in support.go:169-187.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func sampleOpaqueID(prefix string) string {
	return prefix + "-0123456789abcdef"
}

func sampleHostHelloFrame() []byte {
	publicKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	return []byte(fmt.Sprintf(
		`{"type":"host-hello","v":1,"relayHostId":"abcdefghijklmnop","assignmentEpoch":42,`+
			`"hostPublicKeyB64":%q,"appVersion":"1.2.3"}`, publicKey))
}

func sampleInviteCreateFrame() []byte {
	return []byte(fmt.Sprintf(`{"type":"invite-create","reqId":%q,"relayDeviceId":%q}`,
		sampleOpaqueID("req"), sampleOpaqueID("device")))
}

func sampleDeviceRevokeFrame() []byte {
	return []byte(fmt.Sprintf(`{"type":"device-revoke","reqId":%q,"relayDeviceId":%q}`,
		sampleOpaqueID("req"), sampleOpaqueID("device")))
}

func samplePongFrame() []byte {
	return []byte(`{"type":"pong","t":1700000000000}`)
}

// stripControlPayload mirrors connections.payload (support.go:169-187): it
// unmarshals the frame into a map, deletes "type", then re-marshals the rest.
func stripControlPayload(raw []byte, isBinary bool, expectedType string) ([]byte, bool) {
	if isBinary {
		return nil, false
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, false
	}
	typeRaw, ok := object["type"]
	if !ok {
		return nil, false
	}
	var frameType string
	if err := json.Unmarshal(typeRaw, &frameType); err != nil || frameType != expectedType {
		return nil, false
	}
	delete(object, "type")
	stripped, err := json.Marshal(object)
	if err != nil {
		return nil, false
	}
	return stripped, true
}

// dispatchControlFrame mirrors the control OnMessage handler
// (host_control.go:610-652) plus the command switch
// (host_control.go:1138-1345) without database work.
func dispatchControlFrame(raw []byte) error {
	var parsed map[string]json.RawMessage
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return err
	}
	var messageType string
	if rawType, ok := parsed["type"]; ok {
		_ = json.Unmarshal(rawType, &messageType)
	}
	if messageType == "pong" {
		var pingAt *int64
		if rawT, ok := parsed["t"]; ok {
			var value int64
			if json.Unmarshal(rawT, &value) == nil {
				pingAt = &value
			}
		}
		_ = pingAt
		return nil
	}
	switch messageType {
	case "invite-create":
		stripped, ok := stripControlPayload(raw, false, messageType)
		if !ok {
			return fmt.Errorf("invalid %s", messageType)
		}
		_, err := relaycontract.ParseInviteCreate(stripped)
		return err
	case "device-revoke":
		stripped, ok := stripControlPayload(raw, false, messageType)
		if !ok {
			return fmt.Errorf("invalid %s", messageType)
		}
		_, err := relaycontract.ParseDeviceRevoke(stripped)
		return err
	default:
		return nil
	}
}

func BenchmarkControlParse(b *testing.B) {
	hostHello := sampleHostHelloFrame()
	strippedHostHello, ok := stripControlPayload(hostHello, false, "host-hello")
	if !ok {
		b.Fatal("sample host-hello rejected")
	}
	b.Run("HostHello", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := relaycontract.ParseHostHello(strippedHostHello); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("InviteCreate", func(b *testing.B) {
		raw, ok := stripControlPayload(sampleInviteCreateFrame(), false, "invite-create")
		if !ok {
			b.Fatal("sample invite-create rejected")
		}
		b.ReportAllocs()
		for range b.N {
			if _, err := relaycontract.ParseInviteCreate(raw); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Heartbeat", func(b *testing.B) {
		raw := []byte(`{"t":1700000000000}`)
		b.ReportAllocs()
		for range b.N {
			if _, err := relaycontract.ParseHeartbeat(raw); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkControlPayloadStrip(b *testing.B) {
	raw := sampleInviteCreateFrame()
	b.ReportAllocs()
	for range b.N {
		if _, ok := stripControlPayload(raw, false, "invite-create"); !ok {
			b.Fatal("payload rejected")
		}
	}
}

func BenchmarkControlDispatch(b *testing.B) {
	frames := map[string][]byte{
		"pong":          samplePongFrame(),
		"invite-create": sampleInviteCreateFrame(),
		"device-revoke": sampleDeviceRevokeFrame(),
	}
	for name, raw := range frames {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				if err := dispatchControlFrame(raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkControlJSONMapUnmarshal(b *testing.B) {
	raw := sampleHostHelloFrame()
	b.ReportAllocs()
	for range b.N {
		var parsed map[string]json.RawMessage
		if err := json.Unmarshal(raw, &parsed); err != nil {
			b.Fatal(err)
		}
	}
}
