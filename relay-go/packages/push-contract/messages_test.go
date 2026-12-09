package pushcontract

import (
	"strings"
	"testing"
)

func TestNotificationPreservesSourceKeyOrder(t *testing.T) {
	raw := []byte(`{"agentState":null,"title":"t","body":"","source":"plugin","notificationEpoch":"e","notificationSeq":3}`)
	notification, err := ParsePushNotification(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	encoded, _ := notification.MarshalJSON()
	if string(encoded) != string(raw) {
		t.Fatalf("marshal = %s", encoded)
	}
	fingerprint := notification.MarshalEventFingerprintInput("alert")
	want := `{"kind":"alert","agentState":null,"title":"t","body":"","source":"plugin","notificationEpoch":"e","notificationSeq":3}`
	if string(fingerprint) != want {
		t.Fatalf("fingerprint input = %s, want %s", fingerprint, want)
	}
}

func TestNotificationValidation(t *testing.T) {
	base := `{"notificationId":"n","notificationSeq":1,"notificationEpoch":"e","source":"plugin","agentState":null,"title":"t","body":""}`
	if _, err := ParsePushNotification([]byte(base)); err != nil {
		t.Fatalf("base: %v", err)
	}
	cases := []string{
		`{"notificationSeq":1,"notificationEpoch":"e","source":"plugin","agentState":null,"title":"t","body":"","extra":1}`,
		`{"notificationSeq":1,"notificationEpoch":"e","source":"plugin","agentState":null,"title":"t","body":"","kind":"dismiss"}`,
		`{"notificationSeq":1,"notificationEpoch":"e","source":"plugin","agentState":null,"title":"t","body":"","badge":1}`,
		`{"notificationSeq":1,"notificationEpoch":"e","source":"plugin","agentState":null,"title":"","body":""}`,
		`{"notificationSeq":1,"notificationEpoch":"e","source":"plugin","agentState":null,"title":"t","body":"","kind":"badge"}`,
		`{"notificationSeq":1,"notificationEpoch":"e","source":"plugin","agentState":"bogus","title":"t","body":""}`,
		`{"notificationSeq":1,"notificationEpoch":"e","source":"plugin","agentState":null,"title":"t","body":"","notificationId":"bad\nid"}`,
	}
	for _, raw := range cases {
		if _, err := ParsePushNotification([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid notification: %s", raw)
		}
	}
	wide := strings.Repeat("x", 3000)
	if _, err := ParsePushNotification([]byte(`{"notificationSeq":1,"notificationEpoch":"e","source":"plugin","agentState":null,"title":"t","body":"` + wide + `"}`)); err == nil {
		t.Fatal("accepted oversized body")
	}
}

func TestDeviceRegistrationValidation(t *testing.T) {
	ios := `{"v":1,"deviceId":"d","platform":"ios","token":"ab","apnsEnvironment":"sandbox"}`
	if _, err := ParsePushDeviceRegistrationRequest([]byte(ios)); err != nil {
		t.Fatalf("ios: %v", err)
	}
	invalid := []string{
		`{"v":1,"deviceId":"d","platform":"ios","token":"ab"}`,
		`{"v":1,"deviceId":"d","platform":"ios","token":"zz","apnsEnvironment":"sandbox"}`,
		`{"v":1,"deviceId":"d","platform":"android","token":"` + strings.Repeat("a", 32) + `","apnsEnvironment":"sandbox"}`,
		`{"v":1,"deviceId":"d","platform":"android","token":"short"}`,
		`{"v":1,"deviceId":"d","platform":"ios","token":"ab","apnsEnvironment":"sandbox","extra":1}`,
	}
	for _, raw := range invalid {
		if _, err := ParsePushDeviceRegistrationRequest([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid registration: %s", raw)
		}
	}
	android := `{"v":1,"deviceId":"d","platform":"android","token":"` + strings.Repeat("a", 32) + `"}`
	if _, err := ParsePushDeviceRegistrationRequest([]byte(android)); err != nil {
		t.Fatalf("android: %v", err)
	}
}

func TestSendRequestDedupesRegistrationIDs(t *testing.T) {
	raw := `{"v":1,"registrationIds":["b","a","b"],"notification":{"notificationSeq":1,"notificationEpoch":"e","source":"plugin","agentState":null,"title":"t","body":""}}`
	parsed, err := ParsePushSendRequest([]byte(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(parsed.RegistrationIDs) != 2 || parsed.RegistrationIDs[0] != "b" || parsed.RegistrationIDs[1] != "a" {
		t.Fatalf("ids = %v", parsed.RegistrationIDs)
	}
	if _, err := ParsePushSendRequest([]byte(strings.Replace(raw, `["b","a","b"]`, `[]`, 1))); err == nil {
		t.Fatal("accepted empty registrationIds")
	}
}
