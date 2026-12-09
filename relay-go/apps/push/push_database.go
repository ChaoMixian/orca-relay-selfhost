package main

// Port of cloud/apps/push/src/database/*.ts.

import (
	"context"
	"regexp"
	"strings"

	clouddatabase "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/cloud-database"
)

// DURABLE_PUSH_SCHEMA mirrors the durable queue tables.
const DurablePushSchema = `
CREATE TABLE IF NOT EXISTS push_dismissed_events (
  host_fingerprint TEXT NOT NULL,
  notification_epoch TEXT NOT NULL,
  notification_id TEXT NOT NULL,
  notification_seq BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY(host_fingerprint, notification_epoch, notification_id)
);
CREATE INDEX IF NOT EXISTS push_dismissed_retention ON push_dismissed_events(created_at);
CREATE TABLE IF NOT EXISTS push_events (
  event_id TEXT PRIMARY KEY,
  host_fingerprint TEXT NOT NULL,
  kind TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS push_events_quota ON push_events(host_fingerprint, kind, created_at);
CREATE TABLE IF NOT EXISTS push_event_recipients (
  event_id TEXT NOT NULL,
  registration_id TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY(event_id, registration_id)
);
CREATE TABLE IF NOT EXISTS push_delivery_batches (
  batch_id TEXT PRIMARY KEY,
  host_fingerprint TEXT NOT NULL,
  registration_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  state TEXT NOT NULL,
  due_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  lease_token TEXT,
  lease_until BIGINT NOT NULL,
  attempts BIGINT NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS push_events_retention ON push_events(created_at);
CREATE INDEX IF NOT EXISTS push_recipients_retention ON push_event_recipients(created_at);
CREATE INDEX IF NOT EXISTS push_batches_expiry ON push_delivery_batches(expires_at);
CREATE INDEX IF NOT EXISTS push_batches_due ON push_delivery_batches(state, due_at);
CREATE INDEX IF NOT EXISTS push_batches_registration ON push_delivery_batches(registration_id, state);
CREATE INDEX IF NOT EXISTS push_batches_pending_device ON push_delivery_batches(registration_id, due_at, created_at, batch_id) WHERE state = 'pending';
CREATE TABLE IF NOT EXISTS push_badge_counts (
  registration_id TEXT PRIMARY KEY,
  badge BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
`

// PushTokenIndexChars matches the push_devices_token prefix index.
const PushTokenIndexChars = 256

const pushSchema = `
CREATE TABLE IF NOT EXISTS push_challenges (
  challenge_id TEXT PRIMARY KEY,
  host_fingerprint TEXT NOT NULL,
  secret_hash TEXT NOT NULL,
  expires_at BIGINT NOT NULL,
  consumed_at BIGINT
);
CREATE INDEX IF NOT EXISTS push_challenges_expires_at ON push_challenges(expires_at);

CREATE TABLE IF NOT EXISTS push_sessions (
  token_hash TEXT PRIMARY KEY,
  host_fingerprint TEXT NOT NULL,
  expires_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS push_sessions_host ON push_sessions(host_fingerprint);
CREATE INDEX IF NOT EXISTS push_sessions_expires_at ON push_sessions(expires_at);

CREATE TABLE IF NOT EXISTS push_devices (
  registration_id TEXT PRIMARY KEY,
  host_fingerprint TEXT NOT NULL,
  device_id TEXT NOT NULL,
  platform TEXT NOT NULL,
  token TEXT NOT NULL,
  apns_environment TEXT,
  dead_at BIGINT,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS push_devices_host_device
  ON push_devices(host_fingerprint, device_id);
-- A phone's icon total reads every host's registration of its token. A prefix keeps every key
-- under PostgreSQL's B-tree size limit: FCM tokens may be 4,096 characters. It keeps the name a
-- never-deployed full-token revision used, so that revision's IF NOT EXISTS finds it and skips.
CREATE INDEX IF NOT EXISTS push_devices_token
  ON push_devices (substr(token, 1, 256));
`

var sqlCommentPattern = regexp.MustCompile(`--[^\n]*`)

// PushSchemaStatements splits the startup schema the same way the TS helper
// does: comments stripped first so a ';' inside one cannot cut a statement.
func PushSchemaStatements() []string {
	combined := pushSchema + DurablePushSchema
	cleaned := sqlCommentPattern.ReplaceAllString(combined, "")
	parts := strings.Split(cleaned, ";")
	output := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			output = append(output, trimmed)
		}
	}
	return output
}

// OpenPushDatabase opens the push schema database.
func OpenPushDatabase(ctx context.Context, input clouddatabase.OpenCloudDatabaseInput) (clouddatabase.CloudDatabase, error) {
	input.Service = "push"
	input.SchemaStatements = PushSchemaStatements()
	return clouddatabase.OpenCloudDatabase(ctx, input)
}

// OpenInMemoryPushDatabase opens an in-memory SQLite push database.
func OpenInMemoryPushDatabase(ctx context.Context) (clouddatabase.CloudDatabase, error) {
	return clouddatabase.OpenInMemoryCloudDatabase(ctx, PushSchemaStatements())
}

// LimitPushDatabaseConcurrency caps concurrent operations at capacity.
func LimitPushDatabaseConcurrency(database clouddatabase.CloudDatabase, capacity int) clouddatabase.CloudDatabase {
	return &limitedPushDatabase{database: database, tokens: make(chan struct{}, capacity)}
}

// ReserveRequestConnection caps worker and prune traffic at poolMax - 1
// connections so request-path lookups always find one.
func ReserveRequestConnection(database clouddatabase.CloudDatabase, poolMax int) clouddatabase.CloudDatabase {
	reserved := poolMax - 1
	if reserved < 1 {
		reserved = 1
	}
	return LimitPushDatabaseConcurrency(database, reserved)
}

type limitedPushDatabase struct {
	database clouddatabase.CloudDatabase
	tokens   chan struct{}
}

func (d *limitedPushDatabase) admit(ctx context.Context, run func() error) error {
	select {
	case d.tokens <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-d.tokens }()
	return run()
}

func (d *limitedPushDatabase) Dialect() clouddatabase.Dialect { return d.database.Dialect() }

func (d *limitedPushDatabase) Query(ctx context.Context, sql string, params ...any) ([]clouddatabase.Row, error) {
	var rows []clouddatabase.Row
	err := d.admit(ctx, func() error {
		var queryErr error
		rows, queryErr = d.database.Query(ctx, sql, params...)
		return queryErr
	})
	return rows, err
}

func (d *limitedPushDatabase) Transaction(ctx context.Context, operation func(transaction clouddatabase.CloudDatabase) error) error {
	return d.admit(ctx, func() error {
		return d.database.Transaction(ctx, operation)
	})
}

func (d *limitedPushDatabase) LockQuotaScope(ctx context.Context, key string) error {
	return d.database.LockQuotaScope(ctx, key)
}
func (d *limitedPushDatabase) TryLockScope(ctx context.Context, key string) (bool, error) {
	return d.database.TryLockScope(ctx, key)
}
func (d *limitedPushDatabase) TryLockSharedScope(ctx context.Context, key string) (bool, error) {
	return d.database.TryLockSharedScope(ctx, key)
}
func (d *limitedPushDatabase) AfterCommit(fn func()) error { return d.database.AfterCommit(fn) }
func (d *limitedPushDatabase) Close() error                { return d.database.Close() }
