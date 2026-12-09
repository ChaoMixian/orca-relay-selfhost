package main

// Provider payload and header checks (the TS suite leaves these to provider
// integration tests; they pin the exact wire strings here).

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

func alertDelivery() PushDelivery {
	state := contract.PushAgentStateFinished
	notificationID := "note"
	return BuildPushDelivery(BuildPushDeliveryInput{
		ExpiresAt:       1_700_000_060_000,
		RegistrationID:  "reg",
		HostFingerprint: "host",
		Notification: &contract.PushNotification{
			NotificationID:    &notificationID,
			NotificationSeq:   2,
			NotificationEpoch: "epoch",
			Source:            contract.PushSourceAgentTaskComplete,
			AgentState:        &state,
			Title:             "Agent finished",
			Body:              "hi",
		},
	})
}

func TestApnsBodies(t *testing.T) {
	alert := alertDelivery()
	alert.Badge = int64Ptr(5)
	wantAlert := `{"aps":{"alert":{"title":"Agent finished","body":"hi"},"badge":5,"sound":"default","thread-id":"host"},"orca":{"hostFingerprint":"host","notificationId":"note","notificationSeq":2,"notificationEpoch":"epoch","source":"agent-task-complete","agentState":"finished"}}`
	if got := ApnsBody(alert); got != wantAlert {
		t.Fatalf("alert body =\n%s\nwant\n%s", got, wantAlert)
	}

	kind := contract.PushKindBadge
	badge := alert
	badge.Orca.Kind = &kind
	badge.Badge = int64Ptr(3)
	if got, want := ApnsBody(badge), `{"aps":{"badge":3}}`; got != want {
		t.Fatalf("badge body = %s, want %s", got, want)
	}

	dismissKind := contract.PushKindDismiss
	dismiss := alert
	dismiss.Orca.Kind = &dismissKind
	dismiss.Badge = nil
	wantDismiss := `{"aps":{"content-available":1},"orca":{"kind":"dismiss","hostFingerprint":"host","notificationId":"note","notificationSeq":2,"notificationEpoch":"epoch","source":"agent-task-complete","agentState":"finished"}}`
	if got := ApnsBody(dismiss); got != wantDismiss {
		t.Fatalf("dismiss body =\n%s\nwant\n%s", got, wantDismiss)
	}

	silent := alert
	silent.Sound = boolPtr(false)
	if strings.Contains(ApnsBody(silent), `"sound"`) {
		t.Fatalf("silent body has sound: %s", ApnsBody(silent))
	}
}

func int64Ptr(value int64) *int64 { return &value }
func boolPtr(value bool) *bool    { return &value }

func TestApnsSendHeadersAndJWT(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	encoded, _ := x509.MarshalPKCS8PrivateKey(privateKey)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}))
	var captured *ApnsRequest
	client, err := NewApnsClient(ApnsClientOptions{
		Topic:       "com.stably.orca.mobile",
		Credentials: &ApnsCredentials{KeyPEM: keyPEM, KeyID: "ABCDE12345", TeamID: "TEAM123456"},
		Transport: func(request ApnsRequest) (*ApnsResponse, error) {
			captured = &request
			return &ApnsResponse{Status: 200}, nil
		},
		Now: func() int64 { return 1_700_000_000_000 },
	})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	delivery := alertDelivery()
	delivery.Badge = int64Ptr(5)
	outcome := client.Send(delivery, ApnsDevice{Token: "abcd", ApnsEnvironment: contract.ApnsEnvironmentSandbox})
	if outcome.Status != "sent" {
		t.Fatalf("outcome = %+v", outcome)
	}
	if captured == nil {
		t.Fatal("no request")
	}
	if captured.Host != "api.sandbox.push.apple.com" || captured.Path != "/3/device/abcd" {
		t.Fatalf("request = %+v", captured)
	}
	if captured.Headers["apns-topic"] != "com.stably.orca.mobile" ||
		captured.Headers["apns-push-type"] != "alert" ||
		captured.Headers["apns-priority"] != "10" ||
		captured.Headers["apns-expiration"] != "1700000060" ||
		captured.Headers["apns-collapse-id"] != delivery.CollapseID {
		t.Fatalf("headers = %v", captured.Headers)
	}
	authorization := captured.Headers["authorization"]
	if !strings.HasPrefix(authorization, "bearer ") {
		t.Fatalf("authorization = %q", authorization)
	}
	tokenParts := strings.Split(strings.TrimPrefix(authorization, "bearer "), ".")
	if len(tokenParts) != 3 {
		t.Fatalf("jwt parts = %d", len(tokenParts))
	}
	headerJSON, _ := base64.RawURLEncoding.DecodeString(tokenParts[0])
	if string(headerJSON) != `{"alg":"ES256","kid":"ABCDE12345"}` {
		t.Fatalf("header = %s", headerJSON)
	}
	payloadJSON, _ := base64.RawURLEncoding.DecodeString(tokenParts[1])
	if string(payloadJSON) != `{"iss":"TEAM123456","iat":1700000000}` {
		t.Fatalf("payload = %s", payloadJSON)
	}
	signature, _ := base64.RawURLEncoding.DecodeString(tokenParts[2])
	if len(signature) != 64 {
		t.Fatalf("signature length = %d", len(signature))
	}
	digest := sha256.Sum256([]byte(tokenParts[0] + "." + tokenParts[1]))
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	if !ecdsa.Verify(privateKey.Public().(*ecdsa.PublicKey), digest[:], r, s) {
		t.Fatal("signature did not verify")
	}
}

func TestFcmMessageBodyAndOutcomes(t *testing.T) {
	delivery := alertDelivery()
	want := `{"message":{"token":"tok","android":{"priority":"HIGH","ttl":"60s"},"data":{"hostFingerprint":"host","notificationId":"note","notificationSeq":"2","notificationEpoch":"epoch","source":"agent-task-complete","agentState":"finished","title":"Agent finished","message":"hi","tag":"` + delivery.CollapseID + `","channelId":"orca-desktop"}}}`
	body := FcmMessageBody(struct {
		Delivery  PushDelivery
		Token     string
		ChannelID string
		Now       int64
	}{delivery, "tok", "orca-desktop", delivery.ExpiresAt - 60_000})
	if body != want {
		t.Fatalf("body =\n%s\nwant\n%s", body, want)
	}

	silent := delivery
	silent.Sound = boolPtr(false)
	silentBody := FcmMessageBody(struct {
		Delivery  PushDelivery
		Token     string
		ChannelID string
		Now       int64
	}{silent, "tok", "orca-desktop", delivery.ExpiresAt - 60_000})
	if !strings.Contains(silentBody, `"channelId":"orca-desktop-silent"`) || !strings.Contains(silentBody, `"sound":""`) {
		t.Fatalf("silent body = %s", silentBody)
	}

	now := int64(1_700_000_000_000)
	fcm := NewFcmClient(FcmClientOptions{
		ProjectID:   "onorca-cloud",
		AccessToken: func(ctx context.Context) (string, error) { return "access", nil },
		Transport: func(request FcmRequest) (*FcmResponse, error) {
			if request.AccessToken != "access" ||
				request.URL != "https://fcm.googleapis.com/v1/projects/onorca-cloud/messages:send" {
				t.Fatalf("request = %+v", request)
			}
			return &FcmResponse{Status: 404, Body: `{"error":{"status":"UNREGISTERED"}}`}, nil
		},
		Now: func() int64 { return now },
	})
	if outcome := fcm.Send(context.Background(), delivery, FcmDevice{Token: "tok"}); outcome.Status != "dead" {
		t.Fatalf("outcome = %+v", outcome)
	}
}

func TestProviderRetryAfter(t *testing.T) {
	if delay := ProviderRetryAfter("2", 0); delay == nil || *delay != 2000 {
		t.Fatalf("seconds delay = %v", delay)
	}
	if delay := ProviderRetryAfter("bogus", 0); delay != nil {
		t.Fatalf("bogus delay = %v", delay)
	}
	if delay := ProviderRetryAfter("5", 0); delay == nil || *delay != 5000 {
		t.Fatalf("delay = %v", delay)
	}
	if delay := ProviderRetryAfter("", 0); delay != nil {
		t.Fatalf("empty delay = %v", delay)
	}
}
