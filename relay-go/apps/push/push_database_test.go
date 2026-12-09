package main

import (
	"context"
	"testing"

	clouddatabase "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/cloud-database"
)

func TestOpenPushDatabaseFileIsIdempotentAndReadOnlyReopens(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	database, err := OpenPushDatabase(ctx, clouddatabase.OpenCloudDatabaseInput{DataDir: directory, PoolMax: 4})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	tables, err := database.Query(ctx,
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('push_devices', 'push_delivery_batches') ORDER BY name")
	if err != nil || len(tables) != 2 {
		t.Fatalf("tables = %v %v", tables, err)
	}
	if _, err := database.Query(ctx,
		`INSERT INTO push_devices(registration_id, host_fingerprint, device_id, platform, token, apns_environment, dead_at, created_at, updated_at)
		 VALUES ('reg', 'host', 'device', 'android', 'token', NULL, NULL, 1, 1)`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	reopened, err := OpenPushDatabase(ctx, clouddatabase.OpenCloudDatabaseInput{
		DataDir: directory, PoolMax: 4, ReadOnly: true,
	})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	rows, err := reopened.Query(ctx, "SELECT registration_id FROM push_devices")
	if err != nil || len(rows) != 1 || stringValue(rows[0]["registration_id"]) != "reg" {
		t.Fatalf("rows = %v %v", rows, err)
	}
	if _, err := reopened.Query(ctx,
		"INSERT INTO push_devices(registration_id, host_fingerprint, device_id, platform, token, created_at, updated_at) VALUES ('x','h','d','android','t',1,1)"); err == nil {
		t.Fatal("read-only database accepted a write")
	}
}
