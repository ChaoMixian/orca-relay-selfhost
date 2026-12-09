package main

import (
	"context"
	"testing"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

type fakeFCM struct{ outcome PushProviderOutcome }

func (f *fakeFCM) Send(context.Context, PushDelivery, FcmDevice) PushProviderOutcome {
	return f.outcome
}

func TestDispatcherRetiresDeadTokenAndSkipsAndroidBadge(t *testing.T) {
	ctx := context.Background()
	database, err := OpenInMemoryPushDatabase(ctx)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer database.Close()
	devices := NewPushDeviceRegistryStore(database, nil)
	badges := NewPushBadgeCountStore(database, nil)
	registered, err := devices.Upsert(ctx, PushDeviceUpsert{
		HostFingerprint: "host",
		DeviceID:        "phone",
		Platform:        contract.PushPlatformAndroid,
		Token:           fcmTokenFixture,
	})
	if err != nil || !registered.OK {
		t.Fatalf("register: %+v %v", registered, err)
	}
	fcm := &fakeFCM{outcome: deadOutcome("UNREGISTERED")}
	dispatcher := NewPushDispatcher(PushDispatcherOptions{Devices: devices, Badges: badges, Fcm: fcm})
	outcome := dispatcher.SendOnce(ctx, BuildPushDelivery(BuildPushDeliveryInput{
		ExpiresAt: 2_000_000, RegistrationID: registered.RegistrationID, HostFingerprint: "host",
		Notification: alertNotification(),
	}))
	if outcome.Status != "dead" {
		t.Fatalf("outcome = %+v", outcome)
	}
	device, err := devices.FindByID(ctx, registered.RegistrationID)
	if err != nil || device == nil || !device.Dead {
		t.Fatalf("device = %+v %v", device, err)
	}

	second, err := devices.Upsert(ctx, PushDeviceUpsert{
		HostFingerprint: "host",
		DeviceID:        "phone-2",
		Platform:        contract.PushPlatformAndroid,
		Token:           fcmTokenFixture,
	})
	if err != nil || !second.OK {
		t.Fatalf("register second: %+v %v", second, err)
	}
	fcm.outcome = errorOutcome("should_not_send")
	kind := contract.PushKindBadge
	badge := int64(4)
	state := contract.PushAgentStateFinished
	badgeNotification := &contract.PushNotification{
		Kind: &kind, Badge: &badge, NotificationEpoch: "e", NotificationSeq: 1,
		Source: contract.PushSourcePlugin, AgentState: &state, Title: "Orca", Body: "",
	}
	outcome = dispatcher.SendOnce(ctx, BuildPushDelivery(BuildPushDeliveryInput{
		ExpiresAt: 2_000_000, RegistrationID: second.RegistrationID, HostFingerprint: "host",
		Notification: badgeNotification,
	}))
	if outcome.Status != "sent" {
		t.Fatalf("badge outcome = %+v", outcome)
	}
}
