package main

// Port of cloud/apps/push/src/devices/device-registry-store.ts.

import (
	"context"
	"strings"
	"time"

	clouddatabase "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/cloud-database"
	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

const deviceCapLockPrefix = "orca-push-device-cap:"

// PushDeviceRegistration is one registered device.
type PushDeviceRegistration struct {
	RegistrationID  string
	HostFingerprint string
	DeviceID        string
	Platform        contract.PushPlatform
	Token           string
	ApnsEnvironment *contract.ApnsEnvironment
	Dead            bool
}

// PushDeviceUpsertResult mirrors the TS union.
type PushDeviceUpsertResult struct {
	OK             bool
	RegistrationID string
	Reason         string // too_many_devices
}

// PushDeviceUpsert is the upsert input.
type PushDeviceUpsert struct {
	HostFingerprint string
	DeviceID        string
	Platform        contract.PushPlatform
	Token           string
	ApnsEnvironment *contract.ApnsEnvironment
}

func toRegistration(row clouddatabase.Row) PushDeviceRegistration {
	registration := PushDeviceRegistration{
		RegistrationID:  stringValue(row["registration_id"]),
		HostFingerprint: stringValue(row["host_fingerprint"]),
		DeviceID:        stringValue(row["device_id"]),
		Platform:        contract.PushPlatform(stringValue(row["platform"])),
		Token:           stringValue(row["token"]),
		Dead:            row["dead_at"] != nil,
	}
	if environment := row["apns_environment"]; environment != nil {
		parsed := contract.ApnsEnvironment(stringValue(environment))
		registration.ApnsEnvironment = &parsed
	}
	return registration
}

// PushDeviceRegistryStore owns push_devices rows.
type PushDeviceRegistryStore struct {
	database clouddatabase.CloudDatabase
	now      func() int64
}

// NewPushDeviceRegistryStore builds a device registry.
func NewPushDeviceRegistryStore(database clouddatabase.CloudDatabase, now func() int64) *PushDeviceRegistryStore {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &PushDeviceRegistryStore{database: database, now: now}
}

// Upsert keeps a stable host/device registration ID across phone
// re-registration; only tokens rotate.
func (s *PushDeviceRegistryStore) Upsert(ctx context.Context, input PushDeviceUpsert) (PushDeviceUpsertResult, error) {
	now := s.now()
	var result PushDeviceUpsertResult
	err := s.database.Transaction(ctx, func(transaction clouddatabase.CloudDatabase) error {
		// deviceId is caller-chosen, so counting and inserting must not
		// interleave or a burst of new ids would walk straight past the cap.
		if err := transaction.LockQuotaScope(ctx, deviceCapLockPrefix+input.HostFingerprint); err != nil {
			return err
		}
		existing, err := transaction.Query(ctx,
			"SELECT registration_id FROM push_devices WHERE host_fingerprint = ? AND device_id = ?",
			input.HostFingerprint, input.DeviceID)
		if err != nil {
			return err
		}
		if len(existing) > 0 {
			registrationID := stringValue(existing[0]["registration_id"])
			if _, err := transaction.Query(ctx,
				`UPDATE push_devices
				 SET platform = ?, token = ?, apns_environment = ?,
				     dead_at = NULL, updated_at = ?
				 WHERE registration_id = ?`,
				input.Platform, input.Token, nullableEnvironment(input.ApnsEnvironment), now, registrationID); err != nil {
				return err
			}
			result = PushDeviceUpsertResult{OK: true, RegistrationID: registrationID}
			return nil
		}
		countRows, err := transaction.Query(ctx,
			"SELECT COUNT(*) AS devices FROM push_devices WHERE host_fingerprint = ?",
			input.HostFingerprint)
		if err != nil {
			return err
		}
		count := int64(0)
		if len(countRows) > 0 {
			count = intValue(countRows[0]["devices"])
		}
		if count >= int64(contract.PUSH_LIMITS.MaxDevicesPerHost) {
			result = PushDeviceUpsertResult{Reason: "too_many_devices"}
			return nil
		}
		registrationID := randomUUID()
		if _, err := transaction.Query(ctx,
			`INSERT INTO push_devices
			 (registration_id, host_fingerprint, device_id, platform, token, apns_environment,
			  dead_at, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
			registrationID,
			input.HostFingerprint,
			input.DeviceID,
			input.Platform,
			input.Token,
			nullableEnvironment(input.ApnsEnvironment),
			now,
			now,
		); err != nil {
			return err
		}
		result = PushDeviceUpsertResult{OK: true, RegistrationID: registrationID}
		return nil
	})
	return result, err
}

func environmentValue(environment *contract.ApnsEnvironment) string {
	if environment == nil {
		return ""
	}
	return string(*environment)
}

func nullableEnvironment(environment *contract.ApnsEnvironment) any {
	if environment == nil {
		return nil
	}
	return string(*environment)
}

// DeleteOwned deletes one registration owned by the host and its badge row.
func (s *PushDeviceRegistryStore) DeleteOwned(ctx context.Context, hostFingerprint string, registrationID string) (bool, error) {
	deleted := false
	err := s.database.Transaction(ctx, func(transaction clouddatabase.CloudDatabase) error {
		if err := transaction.LockQuotaScope(ctx, deviceCapLockPrefix+hostFingerprint); err != nil {
			return err
		}
		result, err := transaction.Query(ctx,
			"DELETE FROM push_devices WHERE registration_id = ? AND host_fingerprint = ?",
			registrationID, hostFingerprint)
		if err != nil {
			return err
		}
		deleted = len(result) > 0 && intValue(result[0]["changes"]) > 0
		if deleted {
			_, err = transaction.Query(ctx, "DELETE FROM push_badge_counts WHERE registration_id = ?", registrationID)
		}
		return err
	})
	return deleted, err
}

// List returns the host's registrations in creation order.
func (s *PushDeviceRegistryStore) List(ctx context.Context, hostFingerprint string) ([]contract.PushDeviceSummary, error) {
	rows, err := s.database.Query(ctx,
		// Bounded by the device-list response limit, so an oversized table
		// degrades to a truncated list instead of a 500.
		`SELECT registration_id, device_id, platform, dead_at
		 FROM push_devices WHERE host_fingerprint = ? ORDER BY created_at ASC LIMIT ?`,
		hostFingerprint, contract.PUSH_LIMITS.MaxDevicesPerHost)
	if err != nil {
		return nil, err
	}
	devices := make([]contract.PushDeviceSummary, 0, len(rows))
	for _, row := range rows {
		devices = append(devices, contract.PushDeviceSummary{
			RegistrationID: stringValue(row["registration_id"]),
			DeviceID:       stringValue(row["device_id"]),
			Platform:       contract.PushPlatform(stringValue(row["platform"])),
			Dead:           row["dead_at"] != nil,
		})
	}
	return devices, nil
}

// FindOwned returns the host's registrations among the supplied ids.
func (s *PushDeviceRegistryStore) FindOwned(ctx context.Context, hostFingerprint string, registrationIDs []string) (map[string]PushDeviceRegistration, error) {
	owned := make(map[string]PushDeviceRegistration, len(registrationIDs))
	if len(registrationIDs) == 0 {
		return owned, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?, ", len(registrationIDs)), ", ")
	params := make([]any, 0, len(registrationIDs)+1)
	params = append(params, hostFingerprint)
	for _, registrationID := range registrationIDs {
		params = append(params, registrationID)
	}
	rows, err := s.database.Query(ctx,
		`SELECT registration_id, host_fingerprint, device_id, platform, token, apns_environment,
		        dead_at
		 FROM push_devices
		 WHERE host_fingerprint = ? AND registration_id IN (`+placeholders+`)`,
		params...)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		registration := toRegistration(row)
		owned[registration.RegistrationID] = registration
	}
	return owned, nil
}

// FindByID returns one registration or nil.
func (s *PushDeviceRegistryStore) FindByID(ctx context.Context, registrationID string) (*PushDeviceRegistration, error) {
	rows, err := s.database.Query(ctx,
		`SELECT registration_id, host_fingerprint, device_id, platform, token, apns_environment,
		        dead_at
		 FROM push_devices WHERE registration_id = ?`,
		registrationID)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	registration := toRegistration(rows[0])
	return &registration, nil
}

// MarkDead retires the observed token if it is still current.
func (s *PushDeviceRegistryStore) MarkDead(ctx context.Context, observed PushDeviceRegistration) error {
	now := s.now()
	_, err := s.database.Query(ctx,
		`UPDATE push_devices SET dead_at = ?, updated_at = ? WHERE registration_id = ? AND token = ? AND platform = ? AND COALESCE(apns_environment, '') = ?`,
		now,
		now,
		observed.RegistrationID,
		observed.Token,
		observed.Platform,
		environmentValue(observed.ApnsEnvironment),
	)
	return err
}
