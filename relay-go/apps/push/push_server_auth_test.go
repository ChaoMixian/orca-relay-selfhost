package main

// Port of cloud/apps/push/src/http/push-server-auth.test.ts.

import (
	"context"
	"encoding/json"
	"testing"
)

func TestOnlyOwningHostDeletesRegistration(t *testing.T) {
	harness := CreatePushServerHarness(t)
	defer harness.Close()
	owner, err := CreatePushHostKeypair(14)
	if err != nil {
		t.Fatalf("owner keypair: %v", err)
	}
	intruder, err := CreatePushHostKeypair(15)
	if err != nil {
		t.Fatalf("intruder keypair: %v", err)
	}
	ownerToken := harness.SignIn(owner)
	intruderToken := harness.SignIn(intruder)
	registrationID := harness.RegisterAndroid(ownerToken, "device-1")

	forbidden := harness.Authorized("DELETE", "/v1/devices/"+registrationID, intruderToken)
	if forbidden.Code != 404 {
		t.Fatalf("status = %d body = %s", forbidden.Code, forbidden.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(forbidden.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["error"] != "not_found" {
		t.Fatalf("body = %v", body)
	}
	device, err := harness.Server.Devices.FindByID(context.Background(), registrationID)
	if err != nil || device == nil {
		t.Fatalf("device = %+v %v", device, err)
	}
}
