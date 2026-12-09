package main

// Port of cloud/apps/push/src/delivery/push-badge-total.test.ts.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

type fakeAPNS struct {
	bodies []string
}

func (f *fakeAPNS) Send(delivery PushDelivery, device ApnsDevice) PushProviderOutcome {
	f.bodies = append(f.bodies, ApnsBody(delivery))
	return sentOutcome()
}

func (f *fakeAPNS) last(t *testing.T) map[string]any {
	t.Helper()
	if len(f.bodies) == 0 {
		t.Fatal("no APNs bodies")
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(f.bodies[len(f.bodies)-1]), &parsed); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	return parsed
}

func TestPhoneIconShowsSumOfEveryPairedHostsUnreadCount(t *testing.T) {
	ctx := context.Background()
	database, err := OpenInMemoryPushDatabase(ctx)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer database.Close()
	devices := NewPushDeviceRegistryStore(database, nil)
	badges := NewPushBadgeCountStore(database, nil)
	apns := &fakeAPNS{}
	dispatcher := NewPushDispatcher(PushDispatcherOptions{Devices: devices, Badges: badges, Apns: apns})
	deps := BadgeSendDeps{
		Devices: devices, Badges: badges, DeliveryStore: NewDurablePushStore(database, nil, nil),
		Dispatcher: dispatcher, Now: func() int64 { return nowMillis() },
	}
	token := strings.Repeat("ab", 32)
	pair := func(hostFingerprint string) string {
		t.Helper()
		result, err := devices.Upsert(ctx, PushDeviceUpsert{
			HostFingerprint: hostFingerprint,
			DeviceID:        "phone",
			Platform:        contract.PushPlatformIOS,
			Token:           token,
			ApnsEnvironment: environmentPtr(contract.ApnsEnvironmentProduction),
		})
		if err != nil || !result.OK {
			t.Fatalf("pair: %+v %v", result, err)
		}
		return result.RegistrationID
	}
	first := pair("host-a")
	second := pair("host-b")

	if _, err := SendHostBadge(ctx, deps, "host-a", []string{first}, badgeNotification(2), 2); err != nil {
		t.Fatalf("badge a: %v", err)
	}
	if body := apns.last(t); !equalJSON(body, map[string]any{"aps": map[string]any{"badge": float64(2)}}) {
		t.Fatalf("body = %v", body)
	}
	if _, err := SendHostBadge(ctx, deps, "host-b", []string{second}, badgeNotification(3), 3); err != nil {
		t.Fatalf("badge b: %v", err)
	}
	if body := apns.last(t); !equalJSON(body, map[string]any{"aps": map[string]any{"badge": float64(5)}}) {
		t.Fatalf("body = %v", body)
	}
	alert := alertNotification()
	dispatcher.SendOnce(ctx, BuildPushDelivery(BuildPushDeliveryInput{
		ExpiresAt: nowMillis() + 60_000, RegistrationID: second, HostFingerprint: "host-b",
		Notification: alert,
	}))
	body := apns.last(t)
	aps, _ := body["aps"].(map[string]any)
	alertValue, _ := aps["alert"].(map[string]any)
	if alertValue["title"] != "Agent finished" || aps["badge"] != float64(5) {
		t.Fatalf("body = %v", body)
	}
	share, err := badges.ShareOf(ctx, first)
	if err != nil {
		t.Fatalf("share: %v", err)
	}
	if _, err := devices.DeleteOwned(ctx, "host-a", first); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := SendRemovalBadge(ctx, deps, struct {
		RegistrationID string
		Token          string
	}{first, token}, share); err != nil {
		t.Fatalf("removal badge: %v", err)
	}
	if body := apns.last(t); !equalJSON(body, map[string]any{"aps": map[string]any{"badge": float64(3)}}) {
		t.Fatalf("body = %v", body)
	}
}

func nowMillis() int64 {
	return time.Now().UnixMilli()
}

func badgeNotification(badge int64) *contract.PushNotification {
	kind := contract.PushKindBadge
	state := contract.PushAgentStateFinished
	return &contract.PushNotification{
		Kind:              &kind,
		Badge:             &badge,
		NotificationEpoch: "epoch",
		NotificationSeq:   1,
		Source:            contract.PushSourceAgentTaskComplete,
		AgentState:        &state,
		Title:             "Orca",
		Body:              "",
	}
}

func alertNotification() *contract.PushNotification {
	state := contract.PushAgentStateFinished
	return &contract.PushNotification{
		NotificationID:    stringPtr("note-2"),
		NotificationSeq:   2,
		NotificationEpoch: "epoch",
		Source:            contract.PushSourceAgentTaskComplete,
		AgentState:        &state,
		Title:             "Agent finished",
		Body:              "",
	}
}

func stringPtr(value string) *string { return &value }

func equalJSON(left, right any) bool {
	leftJSON, _ := json.Marshal(left)
	rightJSON, _ := json.Marshal(right)
	return string(leftJSON) == string(rightJSON)
}
