package main

// Port of cloud/apps/push/src/host-auth/host-session-store.ts.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"time"

	clouddatabase "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/cloud-database"
	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

// IssuedPushSession is a freshly minted host session.
type IssuedPushSession struct {
	SessionToken    string
	ExpiresAt       int64
	HostFingerprint string
}

// PushSessionLookup mirrors the TS lookup union.
type PushSessionLookup struct {
	OK              bool
	HostFingerprint string
	ExpiresAt       int64
	Reason          string // unknown_session | session_expired
}

func hashSessionToken(sessionToken string) string {
	sum := sha256.Sum256([]byte(sessionToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// PushHostSessionStore mints and resolves bearer sessions.
type PushHostSessionStore struct {
	database clouddatabase.CloudDatabase
	now      func() int64
}

// NewPushHostSessionStore builds a session store.
func NewPushHostSessionStore(database clouddatabase.CloudDatabase, now func() int64) *PushHostSessionStore {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &PushHostSessionStore{database: database, now: now}
}

// Create replaces any existing session for the host with a new one.
func (s *PushHostSessionStore) Create(ctx context.Context, hostFingerprint string) (*IssuedPushSession, error) {
	_, sessionToken := randomBase64URL(32)
	createdAt := s.now()
	expiresAt := createdAt + contract.PUSH_LIMITS.SessionTTLMs
	err := s.database.Transaction(ctx, func(transaction clouddatabase.CloudDatabase) error {
		// One active session per desktop bounds rows even for self-minted hosts
		// that flood proofs.
		if err := transaction.LockQuotaScope(ctx, "orca-push-session:"+hostFingerprint); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx, "DELETE FROM push_sessions WHERE host_fingerprint = ?", hostFingerprint); err != nil {
			return err
		}
		_, err := transaction.Query(ctx,
			`INSERT INTO push_sessions (token_hash, host_fingerprint, expires_at, created_at)
			 VALUES (?, ?, ?, ?)`,
			hashSessionToken(sessionToken), hostFingerprint, expiresAt, createdAt)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &IssuedPushSession{SessionToken: sessionToken, ExpiresAt: expiresAt, HostFingerprint: hostFingerprint}, nil
}

// Resolve looks up a bearer token.
func (s *PushHostSessionStore) Resolve(ctx context.Context, sessionToken string) (PushSessionLookup, error) {
	rows, err := s.database.Query(ctx,
		"SELECT host_fingerprint, expires_at FROM push_sessions WHERE token_hash = ?",
		hashSessionToken(sessionToken))
	if err != nil {
		return PushSessionLookup{}, err
	}
	if len(rows) == 0 {
		return PushSessionLookup{Reason: "unknown_session"}, nil
	}
	expiresAt := intValue(rows[0]["expires_at"])
	// No skew grace here: a 24h session that just expired should be re-minted
	// through the challenge, which is cheap and already handled by the host.
	if s.now() > expiresAt {
		return PushSessionLookup{Reason: "session_expired"}, nil
	}
	return PushSessionLookup{OK: true, HostFingerprint: stringValue(rows[0]["host_fingerprint"]), ExpiresAt: expiresAt}, nil
}

// PruneExpired deletes expired sessions.
func (s *PushHostSessionStore) PruneExpired(ctx context.Context) (int64, error) {
	rows, err := s.database.Query(ctx, "DELETE FROM push_sessions WHERE expires_at < ?", s.now())
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	return intValue(rows[0]["changes"]), nil
}
