package edgeapp

// Port of cloud/apps/relay-edge/src/user-hosts.ts and the erasure-index
// bookkeeping in user-index.ts and host-relay-director.ts.

import (
	"context"
	"encoding/json"
	"sync"
)

const (
	USER_INDEX_PENDING_KEY        = "userIndexPending"
	USER_INDEX_RETRY_MIN_MS int64 = 30_000
	USER_INDEX_RETRY_MAX_MS int64 = 60 * 60 * 1000
)

// UserIndexOp is one index write.
type UserIndexOp string

const (
	UserIndexAdd    UserIndexOp = "add"
	UserIndexRemove UserIndexOp = "remove"
)

// UserIndexPending is a host's unacknowledged index write.
type UserIndexPending struct {
	RelayHostID string                 `json:"relayHostId"`
	Ops         map[string]UserIndexOp `json:"ops"`
	Attempts    int64                  `json:"attempts"`
	RetryAt     int64                  `json:"retryAt"`
}

// UserIndexOps returns the writes one director-native assign needs.
func userIndexOps(userID string, previousUserID *string) map[string]UserIndexOp {
	ops := map[string]UserIndexOp{}
	if previousUserID != nil && *previousUserID != userID {
		ops[*previousUserID] = UserIndexRemove
	}
	ops[userID] = UserIndexAdd
	return ops
}

// MergePending merges new writes into what is still pending, due at once.
func mergePending(pending *UserIndexPending, relayHostID string, ops map[string]UserIndexOp, now int64) UserIndexPending {
	kept := map[string]UserIndexOp{}
	if pending != nil && pending.RelayHostID == relayHostID {
		for userID, op := range pending.Ops {
			kept[userID] = op
		}
	}
	for userID, op := range ops {
		kept[userID] = op
	}
	return UserIndexPending{RelayHostID: relayHostID, Ops: kept, Attempts: 0, RetryAt: now}
}

// AfterFailure keeps only unacknowledged ops, retried with capped backoff.
func afterFailure(pending UserIndexPending, remaining map[string]UserIndexOp, now int64) UserIndexPending {
	attempts := pending.Attempts + 1
	delay := USER_INDEX_RETRY_MIN_MS
	for i := int64(1); i < attempts; i++ {
		delay *= 2
		if delay >= USER_INDEX_RETRY_MAX_MS {
			delay = USER_INDEX_RETRY_MAX_MS
			break
		}
	}
	pending.Ops = remaining
	pending.Attempts = attempts
	pending.RetryAt = now + delay
	return pending
}

// UserHosts is one user's erasure index object.
type UserHosts struct {
	registry *Registry
	env      *Env
	name     string

	mu      sync.Mutex
	db      *ObjectDB
	initErr error
}

// IndexedHost is one row of the index.
type IndexedHost struct {
	RelayHostID string `json:"relayHostId"`
	FirstSeen   int64  `json:"firstSeen"`
	LastSeen    int64  `json:"lastSeen"`
}

func newUserHosts(registry *Registry, name string) *UserHosts {
	actor := &UserHosts{registry: registry, env: registry.env, name: name}
	db, err := OpenObjectDB(registry.env, "user:"+name)
	if err != nil {
		actor.initErr = err
		return actor
	}
	actor.db = db
	return actor
}

func (u *UserHosts) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.db != nil {
		_ = u.db.Close()
	}
}

const hostsDDL = `CREATE TABLE IF NOT EXISTS user_hosts (
  relay_host_id TEXT PRIMARY KEY,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
)`

func (u *UserHosts) hasTableLocked() bool {
	rows, err := u.db.DB.Query(context.Background(), "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'user_hosts'", nil)
	return err == nil && len(rows) > 0
}

// Add is idempotent: a repeat keeps first_seen and moves last_seen forward.
func (u *UserHosts) Add(relayHostID string, now int64) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.initErr != nil {
		return u.initErr
	}
	if _, err := u.db.DB.Query(context.Background(), hostsDDL, nil); err != nil {
		return err
	}
	_, err := u.db.DB.Query(context.Background(),
		`INSERT INTO user_hosts (relay_host_id, first_seen, last_seen) VALUES (?, ?, ?)
		 ON CONFLICT (relay_host_id) DO UPDATE SET last_seen = MAX(last_seen, excluded.last_seen)`,
		[]any{relayHostID, now, now})
	return err
}

// Remove is idempotent and creates no storage for an empty index.
func (u *UserHosts) Remove(relayHostID string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.initErr != nil {
		return u.initErr
	}
	if !u.hasTableLocked() {
		return nil
	}
	_, err := u.db.DB.Query(context.Background(), "DELETE FROM user_hosts WHERE relay_host_id = ?", []any{relayHostID})
	return err
}

// List returns the indexed host ids sorted.
func (u *UserHosts) List() ([]IndexedHost, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.initErr != nil {
		return nil, u.initErr
	}
	if !u.hasTableLocked() {
		return []IndexedHost{}, nil
	}
	rows, err := u.db.DB.Query(context.Background(), "SELECT relay_host_id, first_seen, last_seen FROM user_hosts ORDER BY relay_host_id", nil)
	if err != nil {
		return nil, err
	}
	hosts := make([]IndexedHost, 0, len(rows))
	for _, row := range rows {
		hosts = append(hosts, IndexedHost{RelayHostID: stringValue(row["relay_host_id"]), FirstSeen: numberValue(row["first_seen"]), LastSeen: numberValue(row["last_seen"])})
	}
	return hosts, nil
}

// Erase removes every byte of the index, including recorded admin jtis.
func (u *UserHosts) Erase() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.initErr != nil {
		return u.initErr
	}
	return u.db.DeleteAll()
}

// AdminList is the read-only signed op. An empty index answers before the jti
// is recorded.
func (u *UserHosts) AdminList(replay *AdminReplayGuard) any {
	hosts, err := u.List()
	if err != nil {
		return ReplayRefusal{Outcome: "jti_full"}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(hosts) > 0 {
		if refused := u.claimAdminJtiLocked(replay); refused != nil {
			return *refused
		}
	}
	ids := make([]string, 0, len(hosts))
	for _, host := range hosts {
		ids = append(ids, host.RelayHostID)
	}
	return map[string]any{"outcome": "listed", "relayHostIds": ids}
}

// AdminIndex adds one host from the backfill.
func (u *UserHosts) AdminIndex(relayHostID string, replay *AdminReplayGuard) any {
	u.mu.Lock()
	if u.initErr != nil {
		u.mu.Unlock()
		return ReplayRefusal{Outcome: "jti_full"}
	}
	if refused := u.claimAdminJtiLocked(replay); refused != nil {
		u.mu.Unlock()
		return *refused
	}
	now := nowMs()
	if _, err := u.db.DB.Query(context.Background(), hostsDDL, nil); err != nil {
		u.mu.Unlock()
		return ReplayRefusal{Outcome: "jti_full"}
	}
	_, err := u.db.DB.Query(context.Background(),
		`INSERT INTO user_hosts (relay_host_id, first_seen, last_seen) VALUES (?, ?, ?)
		 ON CONFLICT (relay_host_id) DO UPDATE SET last_seen = MAX(last_seen, excluded.last_seen)`,
		[]any{relayHostID, now, now})
	u.mu.Unlock()
	if err != nil {
		return ReplayRefusal{Outcome: "jti_full"}
	}
	return map[string]any{"outcome": "indexed"}
}

// AdminErase wipes the index after every listed host was erased.
func (u *UserHosts) AdminErase(replay *AdminReplayGuard) any {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.initErr != nil {
		return ReplayRefusal{Outcome: "jti_full"}
	}
	if refused := u.claimAdminJtiLocked(replay); refused != nil {
		return *refused
	}
	if err := u.db.DeleteAll(); err != nil {
		return ReplayRefusal{Outcome: "jti_full"}
	}
	return map[string]any{"outcome": "erased"}
}

func (u *UserHosts) claimAdminJtiLocked(replay *AdminReplayGuard) *ReplayRefusal {
	if replay == nil {
		return nil
	}
	var seen SeenJtis
	found, _ := u.db.KVGet(ADMIN_JTI_KEY, &seen)
	if !found {
		seen = nil
	}
	admission := admitJti(seen, replay, nowMs())
	if admission.Outcome != "fresh" {
		return &ReplayRefusal{Outcome: admission.Outcome}
	}
	_ = u.db.KVPut(ADMIN_JTI_KEY, admission.Seen)
	return nil
}

// jsonBytes is used by the director host object's KV values.
func jsonBytes(value any) []byte {
	encoded, _ := json.Marshal(value)
	return encoded
}
