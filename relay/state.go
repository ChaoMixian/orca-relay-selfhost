package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type invite struct {
	UserID               string `json:"userId"`
	RelayHostID          string `json:"relayHostId"`
	RelayDeviceID        string `json:"relayDeviceId"`
	State                string `json:"state"`
	Attempts             int    `json:"attempts"`
	MaxAttempts          int    `json:"maxAttempts"`
	ExpiresAt            int64  `json:"expiresAt"`
	ReservationID        string `json:"reservationId,omitempty"`
	ReservationExpiresAt int64  `json:"reservationExpiresAt,omitempty"`
	CooldownUntil        int64  `json:"cooldownUntil,omitempty"`
	CreatedAt            int64  `json:"createdAt"`
	UpdatedAt            int64  `json:"updatedAt"`
}

type device struct {
	UserID           string `json:"userId"`
	RelayHostID      string `json:"relayHostId"`
	RelayDeviceID    string `json:"relayDeviceId"`
	CurrentHash      string `json:"currentHash"`
	CurrentVersion   uint   `json:"currentVersion"`
	CurrentExpiresAt int64  `json:"currentExpiresAt"`
	GraceHash        string `json:"graceHash,omitempty"`
	GraceVersion     uint   `json:"graceVersion,omitempty"`
	GraceExpiresAt   int64  `json:"graceExpiresAt,omitempty"`
	RevokedAt        int64  `json:"revokedAt,omitempty"`
	UpdatedAt        int64  `json:"updatedAt"`
}

type basis struct {
	BasisConnID     string `json:"basisConnId"`
	UserID          string `json:"userId"`
	RelayHostID     string `json:"relayHostId"`
	RelayDeviceID   string `json:"relayDeviceId"`
	Generation      uint64 `json:"generation"`
	Kind            string `json:"kind"`
	InviteHash      string `json:"inviteHash,omitempty"`
	AcceptedVersion uint   `json:"acceptedCredentialVersion,omitempty"`
	AcceptedAs      string `json:"acceptedAs,omitempty"`
	Deadline        int64  `json:"deadline"`
	Active          bool   `json:"active"`
}

type assignment struct {
	UserID         string `json:"userId"`
	RelayHostID    string `json:"relayHostId"`
	CellID         string `json:"cellId"`
	CellURL        string `json:"cellUrl"`
	Epoch          uint64 `json:"assignmentEpoch"`
	UpdatedAt      int64  `json:"updatedAt"`
	LeaseExpiresAt int64  `json:"leaseExpiresAt"`
}

type installResult struct {
	V                 int    `json:"v"`
	ReqID             string `json:"reqId"`
	AuthorizationMode string `json:"authorizationMode"`
	CurrentVersion    uint   `json:"currentVersion"`
	ResumeExpiresAt   int64  `json:"resumeExpiresAt"`
	GraceExpiresAt    int64  `json:"graceExpiresAt,omitempty"`
}

type confirmResult struct {
	BasisConnID     string `json:"basisConnId"`
	V               int    `json:"v"`
	ReqID           string `json:"reqId"`
	CurrentVersion  uint   `json:"currentVersion"`
	AcceptedAs      string `json:"acceptedAs"`
	Renewed         bool   `json:"renewed"`
	ResumeExpiresAt int64  `json:"resumeExpiresAt"`
	GraceExpiresAt  int64  `json:"graceExpiresAt,omitempty"`
}

type rateWindow struct {
	WindowStart int64 `json:"windowStart"`
	Count       int   `json:"count"`
}

type stateFile struct {
	Assignments map[string]*assignment    `json:"assignments"`
	Invites     map[string]*invite        `json:"invites"`
	Devices     map[string]*device        `json:"devices"`
	Bases       map[string]*basis         `json:"bases"`
	Installs    map[string]*installResult `json:"installs"`
	Confirms    map[string]*confirmResult `json:"confirms"`
	Rate        map[string]*rateWindow    `json:"rate"`
}

type store struct {
	mu   sync.Mutex
	path string
	data stateFile
}

func withUserHost(userID, hostID string) string { return userID + "\x00" + hostID }

func deviceKey(userID, hostID, deviceID string) string {
	return withUserHost(userID, hostID) + "\x00" + deviceID
}

func installKey(userID, hostID, deviceID, reqID string) string {
	return deviceKey(userID, hostID, deviceID) + "\x00" + reqID
}

func confirmKey(userID, hostID, reqID string) string {
	return withUserHost(userID, hostID) + "\x00" + reqID
}

func openStore(dataDir string) (*store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	s := &store{path: filepath.Join(dataDir, "state.json")}
	s.data = stateFile{
		Assignments: map[string]*assignment{},
		Invites:     map[string]*invite{},
		Devices:     map[string]*device{},
		Bases:       map[string]*basis{},
		Installs:    map[string]*installResult{},
		Confirms:    map[string]*confirmResult{},
		Rate:        map[string]*rateWindow{},
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	if len(raw) > 0 {
		if err := jsonUnmarshal(raw, &s.data); err != nil {
			return nil, fmt.Errorf("parse %s: %w", s.path, err)
		}
	}
	// Defensive: never nil-map after a partial/corrupt-but-parseable file.
	if s.data.Assignments == nil {
		s.data.Assignments = map[string]*assignment{}
	}
	if s.data.Invites == nil {
		s.data.Invites = map[string]*invite{}
	}
	if s.data.Devices == nil {
		s.data.Devices = map[string]*device{}
	}
	if s.data.Bases == nil {
		s.data.Bases = map[string]*basis{}
	}
	if s.data.Installs == nil {
		s.data.Installs = map[string]*installResult{}
	}
	if s.data.Confirms == nil {
		s.data.Confirms = map[string]*confirmResult{}
	}
	if s.data.Rate == nil {
		s.data.Rate = map[string]*rateWindow{}
	}
	return s, nil
}

// persistLocked writes the database atomically. Callers hold s.mu.
func (s *store) persistLocked() error {
	raw, err := jsonMarshal(s.data)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

func (s *store) mutate(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(); err != nil {
		return err
	}
	return s.persistLocked()
}

func (s *store) Ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.path != ""
}

// consumeRateLocked enforces limit events per window. Caller holds s.mu.
func (s *store) consumeRateLocked(scope, kind string, limit int, windowMs int64, now int64) error {
	key := scope + "\x00" + kind
	w := s.data.Rate[key]
	if w == nil || now-w.WindowStart >= windowMs {
		w = &rateWindow{WindowStart: now}
		s.data.Rate[key] = w
	}
	if w.Count >= limit {
		return fmt.Errorf("rate_limited")
	}
	w.Count++
	return nil
}

// ---- invites ----------------------------------------------------------------

func (s *store) CreateInvite(userID, hostID, deviceID string, now int64) (string, *invite, error) {
	token := b64url(randomBytes(32))
	tokenHash := hashCredential(token)
	var created *invite
	err := s.mutate(func() error {
		if err := s.consumeRateLocked("account:"+userID, "invite-mint", inviteMintPerMin, inviteMintWindowMs, now); err != nil {
			return err
		}
		for _, existing := range s.data.Invites {
			if existing.UserID == userID && existing.RelayHostID == hostID && existing.RelayDeviceID == deviceID &&
				(existing.State == "available" || existing.State == "reserved" || existing.State == "cooldown") {
				existing.State = "invalidated"
				existing.ReservationID = ""
				existing.ReservationExpiresAt = 0
				existing.UpdatedAt = now
			}
		}
		created = &invite{
			UserID:        userID,
			RelayHostID:   hostID,
			RelayDeviceID: deviceID,
			State:         "available",
			MaxAttempts:   inviteMaxAttempts,
			ExpiresAt:     now + inviteTTLMs - inviteIssueSkewMs,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		s.data.Invites[tokenHash] = created
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	return token, created, nil
}

type reservation struct {
	UserID          string
	RelayHostID     string
	RelayDeviceID   string
	Kind            string
	TokenHash       string
	ReservationID   string
	LeaseExpiresAt  int64
	AcceptedVersion uint
	AcceptedAs      string
	ResumeExpiresAt int64
	GraceExpiresAt  int64
}

func (s *store) ReserveCredential(hostID, token string, now int64) (*reservation, error) {
	tokenHash := hashCredential(token)
	var out *reservation
	err := s.mutate(func() error {
		if inv := s.data.Invites[tokenHash]; inv != nil && inv.RelayHostID == hostID {
			if inv.ExpiresAt <= now {
				inv.State = "expired"
				inv.UpdatedAt = now
				return nil
			}
			if inv.State == "reserved" && inv.ReservationExpiresAt <= now {
				inv.State = "cooldown"
				inv.ReservationID = ""
				inv.ReservationExpiresAt = 0
				inv.CooldownUntil = now + inviteAttemptCooldown
				inv.UpdatedAt = now
				return nil
			}
			if (inv.State != "available" && !(inv.State == "cooldown" && inv.CooldownUntil <= now)) ||
				inv.Attempts >= inv.MaxAttempts {
				return nil
			}
			lease := inv.ExpiresAt
			if lease > now+inviteReservationLease {
				lease = now + inviteReservationLease
			}
			inv.State = "reserved"
			inv.Attempts++
			inv.ReservationID = newUUID()
			inv.ReservationExpiresAt = lease
			inv.CooldownUntil = 0
			inv.UpdatedAt = now
			out = &reservation{
				UserID:         inv.UserID,
				RelayHostID:    hostID,
				RelayDeviceID:  inv.RelayDeviceID,
				Kind:           "invite",
				TokenHash:      tokenHash,
				ReservationID:  inv.ReservationID,
				LeaseExpiresAt: lease,
			}
			return nil
		}
		if d := s.findDeviceByHashLocked(hostID, tokenHash); d != nil {
			if d.RevokedAt != 0 {
				return nil
			}
			acceptedAs := ""
			version := uint(0)
			if d.CurrentHash == tokenHash && d.CurrentExpiresAt > now {
				acceptedAs = "current"
				version = d.CurrentVersion
			} else if d.GraceHash == tokenHash && d.GraceExpiresAt > now {
				acceptedAs = "grace"
				version = d.GraceVersion
			} else {
				return nil
			}
			out = &reservation{
				UserID:          d.UserID,
				RelayHostID:     hostID,
				RelayDeviceID:   d.RelayDeviceID,
				Kind:            "resume",
				TokenHash:       tokenHash,
				ReservationID:   newUUID(),
				LeaseExpiresAt:  now + attachDeadlineMs,
				AcceptedVersion: version,
				AcceptedAs:      acceptedAs,
				ResumeExpiresAt: d.CurrentExpiresAt,
				GraceExpiresAt:  d.GraceExpiresAt,
			}
			return nil
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *store) findDeviceByHashLocked(hostID, tokenHash string) *device {
	for _, d := range s.data.Devices {
		if d.RelayHostID != hostID {
			continue
		}
		if d.CurrentHash == tokenHash || (d.GraceHash != "" && d.GraceHash == tokenHash) {
			return d
		}
	}
	return nil
}

func (s *store) FailReservation(res *reservation) {
	if res == nil || res.Kind != "invite" {
		return
	}
	_ = s.mutate(func() error {
		inv := s.data.Invites[res.TokenHash]
		if inv == nil || inv.ReservationID != res.ReservationID || inv.State != "reserved" {
			return nil
		}
		now := time.Now().UnixMilli()
		inv.ReservationID = ""
		inv.ReservationExpiresAt = 0
		inv.UpdatedAt = now
		if inv.Attempts >= inv.MaxAttempts {
			inv.State = "invalidated"
		} else {
			inv.State = "cooldown"
			inv.CooldownUntil = now + inviteAttemptCooldown
		}
		return nil
	})
}

// ResolveInvite validates an invite without consuming it (director move checks,
// /v1/resolve, and the phone fast path for a missing seat).
func (s *store) ResolveInvite(hostID, token string, now int64) (userID, deviceID string, ok bool) {
	tokenHash := hashCredential(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	inv := s.data.Invites[tokenHash]
	if inv == nil || inv.RelayHostID != hostID {
		return "", "", false
	}
	stateOK := inv.State == "available" || inv.State == "reserved" || inv.State == "cooldown"
	if !stateOK || inv.Attempts >= inv.MaxAttempts || inv.ExpiresAt <= now {
		return "", "", false
	}
	return inv.UserID, inv.RelayDeviceID, true
}

func (s *store) ResolveResume(hostID, token string, now int64) (userID, deviceID string, ok bool) {
	tokenHash := hashCredential(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.findDeviceByHashLocked(hostID, tokenHash)
	if d == nil || d.RevokedAt != 0 {
		return "", "", false
	}
	valid := (d.CurrentHash == tokenHash && d.CurrentExpiresAt > now) ||
		(d.GraceHash == tokenHash && d.GraceExpiresAt > now)
	if !valid {
		return "", "", false
	}
	return d.UserID, d.RelayDeviceID, true
}

// ---- assignments ------------------------------------------------------------

func (s *store) Assignment(userID, hostID string) *assignment {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.data.Assignments[withUserHost(userID, hostID)]
	if row == nil {
		return nil
	}
	copied := *row
	return &copied
}

// Place returns the host's assignment on this cell, minting an epoch on first
// placement and refreshing its lease afterwards.
func (s *store) Place(userID, hostID, cellID, cellURL string, now int64) (*assignment, error) {
	var out *assignment
	err := s.mutate(func() error {
		key := withUserHost(userID, hostID)
		row := s.data.Assignments[key]
		if row == nil || row.CellID != cellID {
			epoch := uint64(now)
			if row != nil && row.Epoch >= epoch {
				epoch = row.Epoch + 1
			}
			row = &assignment{UserID: userID, RelayHostID: hostID, CellID: cellID, CellURL: cellURL, Epoch: epoch}
			s.data.Assignments[key] = row
		}
		row.UpdatedAt = now
		row.LeaseExpiresAt = now + controlLeaseMs
		copied := *row
		out = &copied
		return nil
	})
	return out, err
}

// VerifyAssignment reports whether a host hello may proceed. The first hello
// before any /v1/assign (combined bootstrap) is admitted and records the epoch.
func (s *store) VerifyAssignment(userID, hostID, cellID string, epoch uint64, now int64) (bool, error) {
	allowed := false
	err := s.mutate(func() error {
		key := withUserHost(userID, hostID)
		row := s.data.Assignments[key]
		if row == nil {
			row = &assignment{UserID: userID, RelayHostID: hostID, CellID: cellID, CellURL: "", Epoch: epoch}
			s.data.Assignments[key] = row
			allowed = true
		} else if row.CellID == cellID && epoch >= row.Epoch {
			row.Epoch = epoch
			allowed = true
		}
		if allowed {
			row.UpdatedAt = now
			row.LeaseExpiresAt = now + controlLeaseMs
		}
		return nil
	})
	return allowed, err
}

// ---- connection bases (install authorization for invitations) ---------------

func (s *store) RecordBasis(b *basis) error {
	return s.mutate(func() error {
		s.data.Bases[b.BasisConnID] = b
		return nil
	})
}

func (s *store) CloseBasis(connID string) {
	_ = s.mutate(func() error {
		if b := s.data.Bases[connID]; b != nil {
			b.Active = false
		}
		return nil
	})
}

// ---- device credentials -----------------------------------------------------

func (s *store) Device(userID, hostID, deviceID string) *device {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.data.Devices[deviceKey(userID, hostID, deviceID)]; d != nil {
		copied := *d
		return &copied
	}
	return nil
}

func (s *store) InstallCredential(userID, hostID string, req deviceCredentialInstall, generation uint64, now int64) (*installResult, string) {
	var out *installResult
	code := ""
	err := s.mutate(func() error {
		key := installKey(userID, hostID, req.RelayDeviceID, req.ReqID)
		if prior := s.data.Installs[key]; prior != nil {
			copied := *prior
			out = &copied
			return nil
		}
		basisInviteHash := ""
		switch req.Authorization.Mode {
		case "relay-basis":
			b := s.data.Bases[req.Authorization.BasisConnID]
			if b == nil || b.UserID != userID || b.RelayHostID != hostID ||
				b.RelayDeviceID != req.RelayDeviceID || b.Generation != generation ||
				b.Kind != "invite" || !b.Active || b.Deadline < now {
				code = "invalid_relay_basis"
				return errors.New(code)
			}
			basisInviteHash = b.InviteHash
		case "authenticated-direct":
			// Upstream records the direct authorization from this same command
			// before installing, so a non-empty id over the token-authenticated
			// control socket is the whole check.
			if req.Authorization.DirectAuthID == "" {
				code = "invalid_direct_authorization"
				return errors.New(code)
			}
		default:
			code = "invalid_request"
			return errors.New(code)
		}
		dkey := deviceKey(userID, hostID, req.RelayDeviceID)
		current := s.data.Devices[dkey]
		if req.ExpectedCurrentHash != "" {
			if current == nil || current.CurrentHash != req.ExpectedCurrentHash {
				code = "current_hash_mismatch"
				return errors.New(code)
			}
		}
		version := uint(1)
		graceExpiresAt := int64(0)
		graceHash := ""
		graceVersion := uint(0)
		if current != nil {
			version = current.CurrentVersion + 1
			graceHash = current.CurrentHash
			graceVersion = current.CurrentVersion
			graceExpiresAt = now + credentialGraceMs
		}
		next := &device{
			UserID:           userID,
			RelayHostID:      hostID,
			RelayDeviceID:    req.RelayDeviceID,
			CurrentHash:      req.NewResumeTokenHash,
			CurrentVersion:   version,
			CurrentExpiresAt: now + resumeTTLMs,
			GraceHash:        graceHash,
			GraceVersion:     graceVersion,
			GraceExpiresAt:   graceExpiresAt,
			UpdatedAt:        now,
		}
		s.data.Devices[dkey] = next
		if basisInviteHash != "" {
			if inv := s.data.Invites[basisInviteHash]; inv != nil {
				inv.State = "consumed"
				inv.ReservationID = ""
				inv.ReservationExpiresAt = 0
				inv.UpdatedAt = now
			}
		} else {
			for _, inv := range s.data.Invites {
				if inv.UserID == userID && inv.RelayHostID == hostID && inv.RelayDeviceID == req.RelayDeviceID &&
					(inv.State == "available" || inv.State == "reserved" || inv.State == "cooldown") {
					inv.State = "invalidated"
					inv.UpdatedAt = now
				}
			}
		}
		out = &installResult{
			V:                 1,
			ReqID:             req.ReqID,
			AuthorizationMode: req.Authorization.Mode,
			CurrentVersion:    version,
			ResumeExpiresAt:   next.CurrentExpiresAt,
			GraceExpiresAt:    graceExpiresAt,
		}
		s.data.Installs[key] = out
		return nil
	})
	if err != nil {
		return nil, code
	}
	return out, ""
}

func (s *store) InstallStatus(userID, hostID, deviceID, reqID string) *installResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.data.Installs[installKey(userID, hostID, deviceID, reqID)]; r != nil {
		copied := *r
		return &copied
	}
	return nil
}

func (s *store) ConfirmResume(userID, hostID, reqID, basisConnID string, generation uint64, now int64) (*confirmResult, string) {
	var out *confirmResult
	code := ""
	err := s.mutate(func() error {
		key := confirmKey(userID, hostID, reqID)
		if prior := s.data.Confirms[key]; prior != nil {
			if prior.BasisConnID != basisConnID {
				code = "confirmation_tuple_mismatch"
				return errors.New(code)
			}
			copied := *prior
			out = &copied
			return nil
		}
		b := s.data.Bases[basisConnID]
		if b == nil || b.UserID != userID || b.RelayHostID != hostID ||
			b.Kind != "resume" || b.Generation != generation || !b.Active || b.Deadline < now {
			code = "confirmation_not_active"
			return errors.New(code)
		}
		d := s.data.Devices[deviceKey(userID, hostID, b.RelayDeviceID)]
		if d == nil {
			code = "credential_not_found"
			return errors.New(code)
		}
		renewed := false
		switch {
		case b.AcceptedAs == "current" && b.AcceptedVersion == d.CurrentVersion && d.CurrentExpiresAt > now:
			renewed = true
			d.CurrentExpiresAt = now + resumeTTLMs
			d.UpdatedAt = now
		case b.AcceptedAs == "grace" && b.AcceptedVersion == d.GraceVersion && d.GraceExpiresAt > now:
			// Current is retired or expired; the grace token answers unchanged.
		default:
			code = "reject_retired"
			return errors.New(code)
		}
		resumeExpiresAt := d.CurrentExpiresAt
		if b.AcceptedAs == "grace" {
			resumeExpiresAt = d.CurrentExpiresAt
		}
		out = &confirmResult{
			BasisConnID:     basisConnID,
			V:               1,
			ReqID:           reqID,
			CurrentVersion:  d.CurrentVersion,
			AcceptedAs:      b.AcceptedAs,
			Renewed:         renewed,
			ResumeExpiresAt: resumeExpiresAt,
			GraceExpiresAt:  d.GraceExpiresAt,
		}
		s.data.Confirms[key] = out
		return nil
	})
	if err != nil {
		return nil, code
	}
	return out, ""
}

func (s *store) RevokeDevice(userID, hostID, deviceID string) {
	_ = s.mutate(func() error {
		now := time.Now().UnixMilli()
		if d := s.data.Devices[deviceKey(userID, hostID, deviceID)]; d != nil {
			d.RevokedAt = now
			d.UpdatedAt = now
		}
		for _, inv := range s.data.Invites {
			if inv.UserID == userID && inv.RelayHostID == hostID && inv.RelayDeviceID == deviceID &&
				(inv.State == "available" || inv.State == "reserved" || inv.State == "cooldown") {
				inv.State = "invalidated"
				inv.UpdatedAt = now
			}
		}
		return nil
	})
}

// cleanup drops terminal invite/install state that no longer authorizes anything.
func (s *store) cleanup(now int64) {
	_ = s.mutate(func() error {
		for hash, inv := range s.data.Invites {
			terminal := inv.State == "consumed" || inv.State == "invalidated" || inv.State == "expired"
			if terminal && now-inv.UpdatedAt > 7*24*60*60*1000 {
				delete(s.data.Invites, hash)
			} else if inv.State == "reserved" && inv.ReservationExpiresAt > 0 && inv.ReservationExpiresAt <= now {
				inv.State = "cooldown"
				inv.ReservationID = ""
				inv.ReservationExpiresAt = 0
				inv.CooldownUntil = now + inviteAttemptCooldown
				inv.UpdatedAt = now
			} else if inv.ExpiresAt <= now && (inv.State == "available" || inv.State == "cooldown") {
				inv.State = "expired"
				inv.UpdatedAt = now
			}
		}
		for key, b := range s.data.Bases {
			if !b.Active || now-b.Deadline > 24*60*60*1000 {
				delete(s.data.Bases, key)
			}
		}
		// Rate windows are only meaningful for a minute.
		for key, w := range s.data.Rate {
			if now-w.WindowStart > 5*60*1000 {
				delete(s.data.Rate, key)
			}
		}
		return nil
	})
}

// sortedKeys is used by tests and diagnostics.
func sortedKeys[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
