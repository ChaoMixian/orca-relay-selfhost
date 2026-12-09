package main

// Port of cloud/apps/push/src/devices/push-badge-count-store.test.ts.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

func badgeFixture(t *testing.T) (context.Context, interface{ Close() error }, func() int64, func(int64), *PushDeviceRegistryStore, *PushBadgeCountStore) {
	t.Helper()
	ctx := context.Background()
	database, err := OpenInMemoryPushDatabase(ctx)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	now := int64(1_000_000)
	clock := func() int64 { return now }
	advance := func(delta int64) { now += delta }
	return ctx, database, clock, advance, NewPushDeviceRegistryStore(database, clock), NewPushBadgeCountStore(database, clock)
}

func TestRegistersPhoneWithTokenLongerThanIndexKey(t *testing.T) {
	ctx, database, _, _, devices, _ := badgeFixture(t)
	defer database.Close()
	longBytes := make([]byte, 3072)
	if _, err := rand.Read(longBytes); err != nil {
		t.Fatalf("random: %v", err)
	}
	longToken := base64.RawURLEncoding.EncodeToString(longBytes)
	result, err := devices.Upsert(ctx, PushDeviceUpsert{
		HostFingerprint: "host-a",
		DeviceID:        "phone",
		Platform:        contract.PushPlatformAndroid,
		Token:           longToken,
	})
	if err != nil || !result.OK {
		t.Fatalf("upsert = %+v, %v", result, err)
	}
}

func TestSumTokenPastIndexPrefixThenDropOnceHostLapses(t *testing.T) {
	ctx, database, _, advance, devices, badges := badgeFixture(t)
	defer database.Close()
	phoneToken := ""
	for range 300 {
		phoneToken += "ab"
	}
	otherPhoneToken := strings.Repeat("ab", 128) + strings.Repeat("cd", 172)
	register := func(hostFingerprint, token string) string {
		t.Helper()
		result, err := devices.Upsert(ctx, PushDeviceUpsert{
			HostFingerprint: hostFingerprint,
			DeviceID:        "phone",
			Platform:        contract.PushPlatformIOS,
			Token:           token,
			ApnsEnvironment: environmentPtr(contract.ApnsEnvironmentProduction),
		})
		if err != nil || !result.OK {
			t.Fatalf("register: %+v %v", result, err)
		}
		return result.RegistrationID
	}
	phone := register("host-a", phoneToken)
	if err := badges.Record(ctx, phone, 4); err != nil {
		t.Fatalf("record: %v", err)
	}
	other := register("host-b", otherPhoneToken)
	if err := badges.Record(ctx, other, 9); err != nil {
		t.Fatalf("record other: %v", err)
	}
	total, present, err := badges.Total(ctx, phoneToken)
	if err != nil || !present || total != 4 {
		t.Fatalf("total = %d %v %v, want 4", total, present, err)
	}
	carrier, err := badges.Carrier(ctx, phoneToken)
	if err != nil || carrier == nil || carrier.RegistrationID != phone {
		t.Fatalf("carrier = %+v %v", carrier, err)
	}
	advance(contract.PUSH_LIMITS.RegistrationLeaseMs + 1)
	total, present, err = badges.Total(ctx, phoneToken)
	if err != nil || !present || total != 0 {
		t.Fatalf("total after lease = %d %v %v, want 0", total, present, err)
	}
}

func environmentPtr(value contract.ApnsEnvironment) *contract.ApnsEnvironment {
	return &value
}
