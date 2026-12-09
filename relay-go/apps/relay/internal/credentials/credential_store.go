package credentials

// Port of cloud/apps/relay/src/credentials/credential-store.ts.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	credentialGraceMs = 24 * 60 * 60 * 1000
	// Issue below released desktops' zero-tolerance inviteTtlMs ceiling so clients
	// lagging by this margin can still pair.
	inviteIssueSkewMarginMs = 30 * 1000
	// Terminal invite readers recheck state/expiry; retain one week only for
	// pairing support, with audit events already durable.
	terminalInviteRetentionMs = 7 * 24 * 60 * 60 * 1000
	// Readers require active/unconsumed and unexpired <=30s deadlines; settled
	// rows cannot authorize again, so one day is forensic margin.
	inactiveAuthorizationRetentionMs = 24 * 60 * 60 * 1000
	// Bounded so one cycle cannot hold row locks or grow WAL without limit; the
	// backlog drains over however many cycles it takes.
	reapBatchRows = 5000
	// Unindexed, a drained reap rescans the whole heap; retention is days, so
	// minutes of reap lag are harmless.
	unindexedReapPauseMs = 5 * 60 * 1000
)

// ConfirmResultRetentionMs is the confirm-result retention window (one week).
const ConfirmResultRetentionMs = 7 * 24 * 60 * 60 * 1000

// AuditEventRetentionMs is the audit-event retention window (90 days).
const AuditEventRetentionMs = 90 * 24 * 60 * 60 * 1000

// ResumeRenewalIntervalMs: memory confirms renew a device at most this often
// (at most once a day of use).
const ResumeRenewalIntervalMs = 24 * 60 * 60 * 1000

// ConfirmResultReapBudget paces the confirm-result reap.
var ConfirmResultReapBudget = HeapWindowReapBudget{
	PagesPerStatement: 16,
	MaxPagesPerTick:   128,
	MaxRowsPerTick:    250,
	BudgetMs:          250,
}

// Credential kinds.
const (
	CredentialKindInvite = "invite"
	CredentialKindResume = "resume"
)

// Install authorization modes.
const (
	AuthorizationModeRelayBasis          = "relay-basis"
	AuthorizationModeAuthenticatedDirect = "authenticated-direct"
)

// AcceptedAs values.
const (
	AcceptedAsCurrent = "current"
	AcceptedAsGrace   = "grace"
)

// RelayIdentity is the user/host pair every credential row belongs to.
type RelayIdentity struct {
	UserID      string
	RelayHostID string
}

// CredentialReservation is an invite or resume reservation.
type CredentialReservation struct {
	RelayIdentity
	CredentialKind            string
	RelayDeviceID             string
	TokenHash                 string
	ReservationID             string
	LeaseExpiresAt            int64
	AcceptedCredentialVersion *int64
	AcceptedAs                *string
	ResumeExpiresAt           *int64
	GraceExpiresAt            *int64
}

// InstallAuthorization selects the install authorization mode.
type InstallAuthorization struct {
	Mode         string
	BasisConnID  string
	DirectAuthID string
}

// InstallInput is one device credential install.
type InstallInput struct {
	RelayIdentity
	RelayDeviceID           string
	ReqID                   string
	NewResumeTokenHash      string
	ExpectedCurrentHash     *string
	OwningControlGeneration int64
	Authorization           InstallAuthorization
}

// DeviceIdentity is the user/device pair a resolved credential names.
type DeviceIdentity struct {
	UserID        string
	RelayDeviceID string
}

// RelayStoreError carries the TypeScript store's error code.
type RelayStoreError struct {
	Code string
}

func (e *RelayStoreError) Error() string { return e.Code }

func storeError(code string) *RelayStoreError { return &RelayStoreError{Code: code} }

// HashCredential hashes a credential token exactly as the TypeScript store.
func HashCredential(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func equalHash(left, right string) bool {
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func number(row database.SqlRow, field string) (int64, error) {
	value, present := row[field]
	if !present {
		return 0, storeError("invalid_" + field)
	}
	// Number(null) is 0, exactly as the TypeScript helper computes it.
	if value == nil {
		return 0, nil
	}
	result, ok := numericValue(value)
	if !ok || result > 1<<53-1 || result < -(1<<53-1) {
		return 0, storeError("invalid_" + field)
	}
	return result, nil
}

func numericValue(value any) (int64, bool) {
	switch typed := value.(type) {
	case int:
		return int64(typed), true
	case int8:
		return int64(typed), true
	case int16:
		return int64(typed), true
	case int32:
		return int64(typed), true
	case int64:
		return typed, true
	case uint:
		return int64(typed), uint64(typed) <= math.MaxInt64
	case uint8:
		return int64(typed), true
	case uint16:
		return int64(typed), true
	case uint32:
		return int64(typed), true
	case uint64:
		return int64(typed), typed <= math.MaxInt64
	case float32:
		v := float64(typed)
		return int64(v), v == math.Trunc(v)
	case float64:
		return int64(typed), typed == math.Trunc(typed)
	case bool:
		if typed {
			return 1, true
		}
		return 0, true
	case string:
		if parsed, err := strconv.ParseInt(typed, 10, 64); err == nil {
			return parsed, true
		}
		parsed, err := strconv.ParseFloat(typed, 64)
		if err != nil || parsed != math.Trunc(parsed) {
			return 0, false
		}
		return int64(parsed), true
	}
	return 0, false
}

func optionalNumber(row database.SqlRow, field string) (*int64, error) {
	value, present := row[field]
	if !present || value == nil {
		return nil, nil
	}
	result, err := number(row, field)
	if err != nil {
		return nil, err
	}
	return &result, nil
}

func stringField(row database.SqlRow, field string) (string, error) {
	value, present := row[field]
	if !present {
		return "", storeError("invalid_" + field)
	}
	text, ok := value.(string)
	if !ok {
		return "", storeError("invalid_" + field)
	}
	return text, nil
}

func jsonString(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

func tokenFamily(device database.SqlRow) (relaycontract.TokenFamily, error) {
	var family relaycontract.TokenFamily
	var err error
	if family.CurrentVersion, err = number(device, "current_version"); err != nil {
		return family, err
	}
	if family.CurrentHash, err = stringField(device, "current_hash"); err != nil {
		return family, err
	}
	if family.CurrentExpiresAt, err = number(device, "current_expires_at"); err != nil {
		return family, err
	}
	if family.GraceVersion, err = optionalNumber(device, "grace_version"); err != nil {
		return family, err
	}
	if value, present := device["grace_hash"]; present {
		if text, ok := value.(string); ok {
			family.GraceHash = &text
		}
	}
	if family.GraceExpiresAt, err = optionalNumber(device, "grace_expires_at"); err != nil {
		return family, err
	}
	if family.RevokedAt, err = optionalNumber(device, "revoked_at"); err != nil {
		return family, err
	}
	return family, nil
}

// resumeReservation is a device row's answer to a resume token: nil when
// revoked, or neither hash is still valid.
func resumeReservation(device database.SqlRow, relayHostID, tokenHash, reservationID string, now int64) (*CredentialReservation, error) {
	revokedAt, err := optionalNumber(device, "revoked_at")
	if err != nil {
		return nil, err
	}
	if revokedAt != nil {
		return nil, nil
	}
	currentHash, err := stringField(device, "current_hash")
	if err != nil {
		return nil, err
	}
	currentExpiresAt, err := number(device, "current_expires_at")
	if err != nil {
		return nil, err
	}
	graceHash, hasGraceHash := device["grace_hash"].(string)
	graceExpiresAt, err := optionalNumber(device, "grace_expires_at")
	if err != nil {
		return nil, err
	}
	var acceptedAs string
	var acceptedCredentialVersion int64
	if equalHash(currentHash, tokenHash) && currentExpiresAt > now {
		acceptedAs = AcceptedAsCurrent
		acceptedCredentialVersion, err = number(device, "current_version")
		if err != nil {
			return nil, err
		}
	} else if hasGraceHash && equalHash(graceHash, tokenHash) && graceExpiresAtValue(graceExpiresAt) > now {
		acceptedAs = AcceptedAsGrace
		acceptedCredentialVersion, err = number(device, "grace_version")
		if err != nil {
			return nil, err
		}
	} else {
		return nil, nil
	}
	userID, err := stringField(device, "user_id")
	if err != nil {
		return nil, err
	}
	relayDeviceID, err := stringField(device, "relay_device_id")
	if err != nil {
		return nil, err
	}
	leaseExpiresAt := now + relaycontract.RELAY_PROTOCOL_LIMITS.HostAttachDeadlineMs
	resumeExpiresAt := currentExpiresAt
	return &CredentialReservation{
		RelayIdentity:             RelayIdentity{UserID: userID, RelayHostID: relayHostID},
		CredentialKind:            CredentialKindResume,
		RelayDeviceID:             relayDeviceID,
		TokenHash:                 tokenHash,
		ReservationID:             reservationID,
		LeaseExpiresAt:            leaseExpiresAt,
		AcceptedCredentialVersion: &acceptedCredentialVersion,
		AcceptedAs:                &acceptedAs,
		ResumeExpiresAt:           &resumeExpiresAt,
		GraceExpiresAt:            graceExpiresAt,
	}, nil
}

func graceExpiresAtValue(value *int64) int64 {
	if value == nil {
		return 0
	}
	return *value
}

// ConnectionBasisInput is the reservation plus its connection basis.
type ConnectionBasisInput struct {
	CredentialReservation
	BasisConnID             string
	OwningControlGeneration int64
	Deadline                int64
}

// DirectAuthorizationInput records a direct authorization grant.
type DirectAuthorizationInput struct {
	RelayIdentity
	RelayDeviceID           string
	DirectAuthID            string
	OwningControlGeneration int64
	Deadline                int64
}

// InstallStatusInput identifies an idempotent install result.
type InstallStatusInput struct {
	RelayIdentity
	RelayDeviceID string
	ReqID         string
}

// CreatedInvite is a freshly minted invite.
type CreatedInvite struct {
	InviteToken string
	ExpiresAt   int64
	MaxAttempts int64
}

// ResumeLookupResult is the outcome of a resume lookup.
type ResumeLookupResult struct {
	Outcome     string
	Reservation *CredentialReservation
}

// Resume lookup outcomes.
const (
	ResumeLookupNone    = "none"
	ResumeLookupRefused = "refused"
	ResumeLookupResume  = "resume"
)

// ConfirmResumeInput is a database-backed resume confirmation.
type ConfirmResumeInput struct {
	RelayIdentity
	ReqID                   string
	BasisConnID             string
	OwningControlGeneration int64
}

// MemoryResumeConfirmInput is a memory-basis resume confirmation.
type MemoryResumeConfirmInput struct {
	RelayIdentity
	ReqID                     string
	BasisConnID               string
	RelayDeviceID             string
	AcceptedCredentialVersion int64
	AcceptedAs                string
}

// MemoryResumeConfirmOptions carries the renewal-failure callback.
type MemoryResumeConfirmOptions struct {
	OnRenewalFailure func(error)
}

// ConsumeRateInput is one rate-window increment.
type ConsumeRateInput struct {
	ScopeKey string
	Kind     string
	Limit    int64
	WindowMs int64
}

// RelayCredentialStore is the credential persistence surface.
type RelayCredentialStore struct {
	database database.RelayDatabase
	now      func() int64

	// committed_at has no index, so a LIMIT delete would plan as a sequential
	// scan of the whole table.
	confirmResultReaper *HeapWindowReaper

	unindexedReapMu        sync.Mutex
	unindexedReapResumesAt map[string]int64

	// Only memory confirms add to it, so its flush timer never starts on a director.
	ResumeAudit *ResumeConfirmedAuditBuffer
}

// NewRelayCredentialStore builds a store; nil now uses wall-clock milliseconds.
func NewRelayCredentialStore(db database.RelayDatabase, now func() int64) *RelayCredentialStore {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	store := &RelayCredentialStore{
		database:               db,
		now:                    now,
		confirmResultReaper:    NewHeapWindowReaper("relay_confirm_results", "committed_at <= ?", ConfirmResultReapBudget, nil, nil),
		unindexedReapResumesAt: make(map[string]int64),
	}
	store.ResumeAudit = NewResumeConfirmedAuditBuffer(db, now, nil)
	return store
}

// CreateInvite mints an invite, invalidating earlier live invites for the device.
func (s *RelayCredentialStore) CreateInvite(ctx context.Context, identity RelayIdentity, relayDeviceID string) (CreatedInvite, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return CreatedInvite{}, err
	}
	inviteToken := base64.RawURLEncoding.EncodeToString(raw[:])
	tokenHash := HashCredential(inviteToken)
	now := s.now()
	expiresAt := now + relaycontract.RELAY_PROTOCOL_LIMITS.InviteTTLMs - inviteIssueSkewMarginMs
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if err := s.consumeRateWith(ctx, transaction, "account:"+identity.UserID, "invite-mint", 30, 60_000, now); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_invites SET state = ?, updated_at = ?
         WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?
           AND state IN (?, ?, ?)`,
			[]any{
				"invalidated", now, identity.UserID, identity.RelayHostID, relayDeviceID,
				"available", "reserved", "cooldown",
			}); err != nil {
			return err
		}
		if err := s.auditWith(ctx, transaction, identity, relayDeviceID, "invite-created", inviteCreatedDetail{ExpiresAt: expiresAt}); err != nil {
			return err
		}
		_, err := transaction.Query(ctx,
			`INSERT INTO relay_invites
         (user_id, relay_host_id, relay_device_id, token_hash, state, attempt_count,
          max_attempts, expires_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			[]any{
				identity.UserID, identity.RelayHostID, relayDeviceID, tokenHash, "available", 0,
				relaycontract.RELAY_PROTOCOL_LIMITS.InviteMaxAttempts, expiresAt, now, now,
			})
		return err
	}, nil)
	if err != nil {
		return CreatedInvite{}, err
	}
	return CreatedInvite{
		InviteToken: inviteToken,
		ExpiresAt:   expiresAt,
		MaxAttempts: relaycontract.RELAY_PROTOCOL_LIMITS.InviteMaxAttempts,
	}, nil
}

// ReserveCredential reserves an invite or resume credential; nil means refused.
// An omitted reservation ID generates one.
func (s *RelayCredentialStore) ReserveCredential(ctx context.Context, relayHostID, token string, reservationID ...string) (*CredentialReservation, error) {
	tokenHash := HashCredential(token)
	now := s.now()
	resolvedReservationID := randomUUID()
	if len(reservationID) > 0 {
		resolvedReservationID = reservationID[0]
	}
	var result *CredentialReservation
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		inviteRows, err := transaction.Query(ctx,
			`SELECT * FROM relay_invites WHERE relay_host_id = ? AND token_hash = ?`,
			[]any{relayHostID, tokenHash})
		if err != nil {
			return err
		}
		if len(inviteRows) > 0 {
			invite := inviteRows[0]
			storedHash, err := stringField(invite, "token_hash")
			if err != nil {
				return err
			}
			if equalHash(storedHash, tokenHash) {
				expiresAt, err := number(invite, "expires_at")
				if err != nil {
					return err
				}
				attempts, err := number(invite, "attempt_count")
				if err != nil {
					return err
				}
				maxAttempts, err := number(invite, "max_attempts")
				if err != nil {
					return err
				}
				state, err := stringField(invite, "state")
				if err != nil {
					return err
				}
				reservationExpiresAt, err := optionalNumber(invite, "reservation_expires_at")
				if err != nil {
					return err
				}
				if expiresAt <= now {
					state = "expired"
				} else if state == "reserved" && graceExpiresAtValue(reservationExpiresAt) <= now {
					if _, err := transaction.Query(ctx,
						`UPDATE relay_invites SET state = ?, reservation_id = NULL,
             reservation_expires_at = NULL, cooldown_until = ?, updated_at = ?
             WHERE token_hash = ?`,
						[]any{
							"cooldown",
							now + relaycontract.RELAY_PROTOCOL_LIMITS.InviteAttemptCooldownMs,
							now,
							tokenHash,
						}); err != nil {
						return err
					}
					return nil
				}
				cooldownUntil, err := optionalNumber(invite, "cooldown_until")
				if err != nil {
					return err
				}
				if (state != "available" && !(state == "cooldown" && graceExpiresAtValue(cooldownUntil) <= now)) ||
					attempts >= maxAttempts {
					return nil
				}
				leaseExpiresAt := min(expiresAt, now+relaycontract.RELAY_PROTOCOL_LIMITS.InviteReservationLeaseMs)
				if _, err := transaction.Query(ctx,
					`UPDATE relay_invites SET state = ?, attempt_count = ?, reservation_id = ?,
           reservation_expires_at = ?, cooldown_until = NULL, updated_at = ?
           WHERE token_hash = ?`,
					[]any{"reserved", attempts + 1, resolvedReservationID, leaseExpiresAt, now, tokenHash}); err != nil {
					return err
				}
				userID, err := stringField(invite, "user_id")
				if err != nil {
					return err
				}
				relayDeviceID, err := stringField(invite, "relay_device_id")
				if err != nil {
					return err
				}
				result = &CredentialReservation{
					RelayIdentity:  RelayIdentity{UserID: userID, RelayHostID: relayHostID},
					CredentialKind: CredentialKindInvite,
					RelayDeviceID:  relayDeviceID,
					TokenHash:      tokenHash,
					ReservationID:  resolvedReservationID,
					LeaseExpiresAt: leaseExpiresAt,
				}
				return nil
			}
		}

		deviceRows, err := transaction.Query(ctx,
			`SELECT * FROM relay_devices
         WHERE relay_host_id = ? AND (current_hash = ? OR grace_hash = ?)`,
			[]any{relayHostID, tokenHash, tokenHash})
		if err != nil {
			return err
		}
		if len(deviceRows) == 0 {
			return nil
		}
		result, err = resumeReservation(deviceRows[0], relayHostID, tokenHash, resolvedReservationID, now)
		return err
	}, nil)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// LookupResume is step 6's one-read resume; a device row refusing this token
// closes the phone, as ReserveCredential would.
func (s *RelayCredentialStore) LookupResume(ctx context.Context, relayHostID, token string, reservationID ...string) (ResumeLookupResult, error) {
	return s.LookupResumeHash(ctx, relayHostID, HashCredential(token), reservationID...)
}

// LookupResumeHash is LookupResume from the token's hash.
func (s *RelayCredentialStore) LookupResumeHash(ctx context.Context, relayHostID, tokenHash string, reservationID ...string) (ResumeLookupResult, error) {
	resolvedReservationID := randomUUID()
	if len(reservationID) > 0 {
		resolvedReservationID = reservationID[0]
	}
	rows, err := s.database.Query(ctx,
		`SELECT * FROM relay_devices
       WHERE relay_host_id = ? AND (current_hash = ? OR grace_hash = ?)`,
		[]any{relayHostID, tokenHash, tokenHash})
	if err != nil {
		return ResumeLookupResult{}, err
	}
	if len(rows) == 0 {
		return ResumeLookupResult{Outcome: ResumeLookupNone}, nil
	}
	reservation, err := resumeReservation(rows[0], relayHostID, tokenHash, resolvedReservationID, s.now())
	if err != nil {
		return ResumeLookupResult{}, err
	}
	if reservation == nil {
		return ResumeLookupResult{Outcome: ResumeLookupRefused}, nil
	}
	return ResumeLookupResult{Outcome: ResumeLookupResume, Reservation: reservation}, nil
}

// RecordConnectionBasis records the basis a reserved credential attached on.
func (s *RelayCredentialStore) RecordConnectionBasis(ctx context.Context, input ConnectionBasisInput) error {
	now := s.now()
	var inviteTokenHash any
	if input.CredentialKind == CredentialKindInvite {
		inviteTokenHash = input.TokenHash
	}
	var acceptedVersion any
	if input.AcceptedCredentialVersion != nil {
		acceptedVersion = *input.AcceptedCredentialVersion
	}
	var acceptedAs any
	if input.AcceptedAs != nil {
		acceptedAs = *input.AcceptedAs
	}
	_, err := s.database.Query(ctx,
		`INSERT INTO relay_connection_bases
       (basis_conn_id, user_id, relay_host_id, relay_device_id, owning_control_generation,
        credential_kind, invite_token_hash, accepted_credential_version, accepted_as,
        deadline, active, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		[]any{
			input.BasisConnID, input.UserID, input.RelayHostID, input.RelayDeviceID,
			input.OwningControlGeneration, input.CredentialKind,
			inviteTokenHash, acceptedVersion, acceptedAs, input.Deadline, 1, now,
		})
	return err
}

// FailReservation settles a failed invite reservation.
func (s *RelayCredentialStore) FailReservation(ctx context.Context, reservation CredentialReservation) error {
	if reservation.CredentialKind != CredentialKindInvite {
		return nil
	}
	now := s.now()
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		rows, err := transaction.Query(ctx,
			`SELECT attempt_count, max_attempts FROM relay_invites
         WHERE token_hash = ? AND reservation_id = ? AND state = ?`,
			[]any{reservation.TokenHash, reservation.ReservationID, "reserved"})
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		attemptCount, err := number(rows[0], "attempt_count")
		if err != nil {
			return err
		}
		maxAttempts, err := number(rows[0], "max_attempts")
		if err != nil {
			return err
		}
		exhausted := attemptCount >= maxAttempts
		var cooldownUntil any
		if !exhausted {
			cooldownUntil = now + relaycontract.RELAY_PROTOCOL_LIMITS.InviteAttemptCooldownMs
		}
		_, err = transaction.Query(ctx,
			`UPDATE relay_invites SET state = ?, reservation_id = NULL,
         reservation_expires_at = NULL, cooldown_until = ?, updated_at = ?
         WHERE token_hash = ? AND reservation_id = ?`,
			[]any{
				conditional(exhausted, "invalidated", "cooldown"),
				cooldownUntil,
				now,
				reservation.TokenHash,
				reservation.ReservationID,
			})
		return err
	}, nil)
}

func conditional(condition bool, whenTrue, whenFalse string) string {
	if condition {
		return whenTrue
	}
	return whenFalse
}

// RecordDirectAuthorization records a direct authorization grant.
func (s *RelayCredentialStore) RecordDirectAuthorization(ctx context.Context, input DirectAuthorizationInput) error {
	_, err := s.database.Query(ctx,
		`INSERT INTO relay_direct_authorizations
       (direct_auth_id, user_id, relay_host_id, relay_device_id,
        owning_control_generation, deadline)
       VALUES (?, ?, ?, ?, ?, ?)`,
		[]any{
			input.DirectAuthID, input.UserID, input.RelayHostID, input.RelayDeviceID,
			input.OwningControlGeneration, input.Deadline,
		})
	return err
}

// InstallCredential installs a device credential, retrying transient failures.
func (s *RelayCredentialStore) InstallCredential(ctx context.Context, input InstallInput) (*relaycontract.DeviceCredentialInstalled, error) {
	var lastError error
	for attempt := 0; attempt <= 3; attempt++ {
		result, err := s.installCredentialOnce(ctx, input)
		if err == nil {
			return result, nil
		}
		var storeErr *RelayStoreError
		if errors.As(err, &storeErr) {
			return nil, err
		}
		committed, statusErr := s.InstallStatus(ctx, InstallStatusInput{
			RelayIdentity: input.RelayIdentity,
			RelayDeviceID: input.RelayDeviceID,
			ReqID:         input.ReqID,
		})
		if statusErr != nil {
			return nil, statusErr
		}
		if committed != nil {
			return committed, nil
		}
		if !isRetryableInstallError(errorCode(err)) || attempt == 3 {
			return nil, err
		}
		lastError = err
	}
	return nil, lastError
}

func isRetryableInstallError(code string) bool {
	switch code {
	case "23505", "40P01", "55P03", "40001":
		return true
	}
	return false
}

type errorCoder interface{ Code() string }
type sqlStater interface{ SQLState() string }

func errorCode(err error) string {
	var coder errorCoder
	if errors.As(err, &coder) {
		return coder.Code()
	}
	var stater sqlStater
	if errors.As(err, &stater) {
		return stater.SQLState()
	}
	return ""
}

func (s *RelayCredentialStore) installCredentialOnce(ctx context.Context, input InstallInput) (*relaycontract.DeviceCredentialInstalled, error) {
	var result *relaycontract.DeviceCredentialInstalled
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		existing, err := s.installStatusWith(ctx, transaction, InstallStatusInput{
			RelayIdentity: input.RelayIdentity,
			RelayDeviceID: input.RelayDeviceID,
			ReqID:         input.ReqID,
		})
		if err != nil {
			return err
		}
		if existing != nil {
			result = existing
			return nil
		}
		now := s.now()
		basisInviteHash, err := s.validateInstallAuthorization(ctx, transaction, input, now)
		if err != nil {
			return err
		}
		devices, err := transaction.Query(ctx,
			`SELECT * FROM relay_devices
         WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?`,
			[]any{input.UserID, input.RelayHostID, input.RelayDeviceID})
		if err != nil {
			return err
		}
		var current database.SqlRow
		if len(devices) > 0 {
			current = devices[0]
		}
		if input.ExpectedCurrentHash != nil {
			if current == nil {
				return storeError("current_hash_mismatch")
			}
			currentHash, err := stringField(current, "current_hash")
			if err != nil {
				return err
			}
			if !equalHash(currentHash, *input.ExpectedCurrentHash) {
				return storeError("current_hash_mismatch")
			}
		}
		var currentVersion int64 = 1
		if current != nil {
			version, err := number(current, "current_version")
			if err != nil {
				return err
			}
			currentVersion = version + 1
		}
		resumeExpiresAt := now + relaycontract.RELAY_PROTOCOL_LIMITS.ResumeTTLMs
		var graceExpiresAt *int64
		if current != nil {
			value := now + credentialGraceMs
			graceExpiresAt = &value
		}
		var previousHash any
		var previousVersion any
		if current != nil {
			value, err := stringField(current, "current_hash")
			if err != nil {
				return err
			}
			previousHash = value
			version, err := number(current, "current_version")
			if err != nil {
				return err
			}
			previousVersion = version
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_devices
         (user_id, relay_host_id, relay_device_id, current_hash, current_version,
          current_expires_at, grace_hash, grace_version, grace_expires_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (user_id, relay_host_id, relay_device_id) DO UPDATE SET
          current_hash = excluded.current_hash,
          current_version = excluded.current_version,
          current_expires_at = excluded.current_expires_at,
          grace_hash = excluded.grace_hash,
          grace_version = excluded.grace_version,
          grace_expires_at = excluded.grace_expires_at,
          revoked_at = NULL,
          updated_at = excluded.updated_at`,
			[]any{
				input.UserID, input.RelayHostID, input.RelayDeviceID, input.NewResumeTokenHash,
				currentVersion, resumeExpiresAt, previousHash, previousVersion, graceExpiresAt, now,
			}); err != nil {
			return err
		}
		if basisInviteHash != nil {
			if _, err := transaction.Query(ctx,
				`UPDATE relay_invites SET state = ?, reservation_id = NULL,
           reservation_expires_at = NULL, updated_at = ? WHERE token_hash = ?`,
				[]any{"consumed", now, *basisInviteHash}); err != nil {
				return err
			}
		} else {
			if _, err := transaction.Query(ctx,
				`UPDATE relay_invites SET state = ?, reservation_id = NULL,
           reservation_expires_at = NULL, updated_at = ?
           WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?
             AND state IN (?, ?, ?)`,
				[]any{
					"invalidated", now, input.UserID, input.RelayHostID, input.RelayDeviceID,
					"available", "reserved", "cooldown",
				}); err != nil {
				return err
			}
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_direct_authorizations SET consumed_at = ?
         WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?
           AND consumed_at IS NULL`,
			[]any{now, input.UserID, input.RelayHostID, input.RelayDeviceID}); err != nil {
			return err
		}
		installed := &relaycontract.DeviceCredentialInstalled{
			V:                 1,
			ReqID:             input.ReqID,
			AuthorizationMode: input.Authorization.Mode,
			CurrentVersion:    currentVersion,
			ResumeExpiresAt:   resumeExpiresAt,
			GraceExpiresAt:    graceExpiresAt,
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_install_results
         (user_id, relay_host_id, relay_device_id, req_id, authorization_mode,
          result_json, committed_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			[]any{
				input.UserID, input.RelayHostID, input.RelayDeviceID, input.ReqID,
				input.Authorization.Mode, jsonString(deviceCredentialInstalledJSON{
					V:                 installed.V,
					ReqID:             installed.ReqID,
					AuthorizationMode: installed.AuthorizationMode,
					CurrentVersion:    installed.CurrentVersion,
					ResumeExpiresAt:   installed.ResumeExpiresAt,
					GraceExpiresAt:    installed.GraceExpiresAt,
				}), now,
			}); err != nil {
			return err
		}
		if err := s.auditWith(ctx, transaction, input.RelayIdentity, input.RelayDeviceID, "credential-installed", credentialInstalledDetail{
			ReqID:             input.ReqID,
			AuthorizationMode: input.Authorization.Mode,
			CurrentVersion:    currentVersion,
		}); err != nil {
			return err
		}
		result = installed
		return nil
	}, nil)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// InstallStatus reads a committed install result.
func (s *RelayCredentialStore) InstallStatus(ctx context.Context, input InstallStatusInput) (*relaycontract.DeviceCredentialInstalled, error) {
	return s.installStatusWith(ctx, s.database, input)
}

func (s *RelayCredentialStore) installStatusWith(ctx context.Context, db database.RelayDatabase, input InstallStatusInput) (*relaycontract.DeviceCredentialInstalled, error) {
	rows, err := db.Query(ctx,
		`SELECT result_json FROM relay_install_results
       WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ? AND req_id = ?`,
		[]any{input.UserID, input.RelayHostID, input.RelayDeviceID, input.ReqID})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	encoded, err := stringField(rows[0], "result_json")
	if err != nil {
		return nil, err
	}
	var payload deviceCredentialInstalledJSON
	if err := json.Unmarshal([]byte(encoded), &payload); err != nil {
		return nil, err
	}
	result := payload.toContract()
	return &result, nil
}

type deviceCredentialInstalledJSON struct {
	V                 int64  `json:"v"`
	ReqID             string `json:"reqId"`
	AuthorizationMode string `json:"authorizationMode"`
	CurrentVersion    int64  `json:"currentVersion"`
	ResumeExpiresAt   int64  `json:"resumeExpiresAt"`
	GraceExpiresAt    *int64 `json:"graceExpiresAt,omitempty"`
}

func (payload deviceCredentialInstalledJSON) toContract() relaycontract.DeviceCredentialInstalled {
	return relaycontract.DeviceCredentialInstalled{
		V:                 payload.V,
		ReqID:             payload.ReqID,
		AuthorizationMode: payload.AuthorizationMode,
		CurrentVersion:    payload.CurrentVersion,
		ResumeExpiresAt:   payload.ResumeExpiresAt,
		GraceExpiresAt:    payload.GraceExpiresAt,
	}
}

// ConfirmResume confirms a database-backed resume and records the result.
func (s *RelayCredentialStore) ConfirmResume(ctx context.Context, input ConfirmResumeInput) (*relaycontract.DeviceResumeConfirmed, error) {
	var result *relaycontract.DeviceResumeConfirmed
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		prior, err := transaction.Query(ctx,
			`SELECT basis_conn_id, result_json FROM relay_confirm_results
         WHERE user_id = ? AND relay_host_id = ? AND req_id = ?`,
			[]any{input.UserID, input.RelayHostID, input.ReqID})
		if err != nil {
			return err
		}
		if len(prior) > 0 {
			priorBasis, err := stringField(prior[0], "basis_conn_id")
			if err != nil {
				return err
			}
			if priorBasis != input.BasisConnID {
				return storeError("confirmation_tuple_mismatch")
			}
			encoded, err := stringField(prior[0], "result_json")
			if err != nil {
				return err
			}
			var payload deviceResumeConfirmedJSON
			if err := json.Unmarshal([]byte(encoded), &payload); err != nil {
				return err
			}
			confirmed := payload.toContract()
			result = &confirmed
			return nil
		}
		rows, err := transaction.Query(ctx,
			`SELECT * FROM relay_connection_bases WHERE basis_conn_id = ?`,
			[]any{input.BasisConnID})
		if err != nil {
			return err
		}
		var basis database.SqlRow
		if len(rows) > 0 {
			basis = rows[0]
		}
		now := s.now()
		if basis == nil {
			return storeError("confirmation_not_active")
		}
		matches, matchErr := basisMatches(basis, input.UserID, input.RelayHostID, CredentialKindResume, input.OwningControlGeneration, now)
		if matchErr != nil {
			return matchErr
		}
		if !matches {
			return storeError("confirmation_not_active")
		}
		relayDeviceID, err := stringField(basis, "relay_device_id")
		if err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_devices SET updated_at = updated_at
         WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?`,
			[]any{input.UserID, input.RelayHostID, relayDeviceID}); err != nil {
			return err
		}
		devices, err := transaction.Query(ctx,
			`SELECT * FROM relay_devices
         WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?`,
			[]any{input.UserID, input.RelayHostID, relayDeviceID})
		if err != nil {
			return err
		}
		if len(devices) == 0 {
			return storeError("credential_not_found")
		}
		device := devices[0]
		acceptedVersion, err := number(basis, "accepted_credential_version")
		if err != nil {
			return err
		}
		family, err := tokenFamily(device)
		if err != nil {
			return err
		}
		decision := relaycontract.DecideResumeCommit(family, acceptedVersion, now)
		if strings.HasPrefix(string(decision), "reject-") {
			return storeError(string(decision))
		}
		renewed := decision == relaycontract.ResumeCommitRenewCurrent
		resumeExpiresAt, err := number(device, "current_expires_at")
		if err != nil {
			return err
		}
		if renewed {
			resumeExpiresAt = now + relaycontract.RELAY_PROTOCOL_LIMITS.ResumeTTLMs
			if _, err := transaction.Query(ctx,
				`UPDATE relay_devices SET current_expires_at = ?, updated_at = ?
           WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?`,
				[]any{resumeExpiresAt, now, input.UserID, input.RelayHostID, relayDeviceID}); err != nil {
				return err
			}
		}
		currentVersion, err := number(device, "current_version")
		if err != nil {
			return err
		}
		graceExpiresAt, err := optionalNumber(device, "grace_expires_at")
		if err != nil {
			return err
		}
		acceptedAs, err := stringField(basis, "accepted_as")
		if err != nil {
			return err
		}
		confirmed := &relaycontract.DeviceResumeConfirmed{
			V:               1,
			ReqID:           input.ReqID,
			CurrentVersion:  currentVersion,
			AcceptedAs:      acceptedAs,
			Renewed:         renewed,
			ResumeExpiresAt: resumeExpiresAt,
			GraceExpiresAt:  graceExpiresAt,
		}
		deadline, err := number(basis, "deadline")
		if err != nil {
			return err
		}
		tuple := confirmTupleJSON{
			RelayDeviceID:             relayDeviceID,
			AcceptedCredentialVersion: acceptedVersion,
			AcceptedAs:                acceptedAs,
			ConfirmDeadline:           deadline,
			OwningControlGeneration:   input.OwningControlGeneration,
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_confirm_results
         (user_id, relay_host_id, req_id, basis_conn_id, tuple_json, result_json, committed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
			[]any{
				input.UserID, input.RelayHostID, input.ReqID, input.BasisConnID,
				jsonString(tuple), jsonString(deviceResumeConfirmedJSON{
					V:               confirmed.V,
					ReqID:           confirmed.ReqID,
					CurrentVersion:  confirmed.CurrentVersion,
					AcceptedAs:      confirmed.AcceptedAs,
					Renewed:         confirmed.Renewed,
					ResumeExpiresAt: confirmed.ResumeExpiresAt,
					GraceExpiresAt:  confirmed.GraceExpiresAt,
				}), now,
			}); err != nil {
			return err
		}
		if err := s.auditWith(ctx, transaction, input.RelayIdentity, relayDeviceID, "resume-confirmed", ResumeConfirmedDetail{
			ReqID:       input.ReqID,
			BasisConnID: input.BasisConnID,
			Renewed:     renewed,
		}); err != nil {
			return err
		}
		result = confirmed
		return nil
	}, nil)
	if err != nil {
		return nil, err
	}
	return result, nil
}

func basisMatches(basis database.SqlRow, userID, relayHostID, kind string, generation, now int64) (bool, error) {
	storedUser, err := stringField(basis, "user_id")
	if err != nil {
		return false, err
	}
	if storedUser != userID {
		return false, nil
	}
	storedHost, err := stringField(basis, "relay_host_id")
	if err != nil {
		return false, err
	}
	if storedHost != relayHostID {
		return false, nil
	}
	storedKind, err := stringField(basis, "credential_kind")
	if err != nil {
		return false, err
	}
	if storedKind != kind {
		return false, nil
	}
	storedGeneration, err := number(basis, "owning_control_generation")
	if err != nil {
		return false, err
	}
	if storedGeneration != generation {
		return false, nil
	}
	active, err := number(basis, "active")
	if err != nil {
		return false, err
	}
	if active != 1 {
		return false, nil
	}
	deadline, err := number(basis, "deadline")
	if err != nil {
		return false, err
	}
	if deadline < now {
		return false, nil
	}
	return true, nil
}

type confirmTupleJSON struct {
	RelayDeviceID             string `json:"relayDeviceId"`
	AcceptedCredentialVersion int64  `json:"acceptedCredentialVersion"`
	AcceptedAs                string `json:"acceptedAs"`
	ConfirmDeadline           int64  `json:"confirmDeadline"`
	OwningControlGeneration   int64  `json:"owningControlGeneration"`
}

type deviceResumeConfirmedJSON struct {
	V               int64  `json:"v"`
	ReqID           string `json:"reqId"`
	CurrentVersion  int64  `json:"currentVersion"`
	AcceptedAs      string `json:"acceptedAs"`
	Renewed         bool   `json:"renewed"`
	ResumeExpiresAt int64  `json:"resumeExpiresAt"`
	GraceExpiresAt  *int64 `json:"graceExpiresAt,omitempty"`
}

func (payload deviceResumeConfirmedJSON) toContract() relaycontract.DeviceResumeConfirmed {
	return relaycontract.DeviceResumeConfirmed{
		V:               payload.V,
		ReqID:           payload.ReqID,
		CurrentVersion:  payload.CurrentVersion,
		AcceptedAs:      payload.AcceptedAs,
		Renewed:         payload.Renewed,
		ResumeExpiresAt: payload.ResumeExpiresAt,
		GraceExpiresAt:  payload.GraceExpiresAt,
	}
}

// ConfirmMemoryResume reads one device and renews at most daily; current-version
// replies always use renewed:true with stored expiry so phones schedule future
// renewals.
func (s *RelayCredentialStore) ConfirmMemoryResume(ctx context.Context, input MemoryResumeConfirmInput, options MemoryResumeConfirmOptions) (relaycontract.DeviceResumeConfirmed, error) {
	now := s.now()
	devices, err := s.database.Query(ctx,
		`SELECT * FROM relay_devices
       WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?`,
		[]any{input.UserID, input.RelayHostID, input.RelayDeviceID})
	if err != nil {
		return relaycontract.DeviceResumeConfirmed{}, err
	}
	if len(devices) == 0 {
		return relaycontract.DeviceResumeConfirmed{}, storeError("credential_not_found")
	}
	device := devices[0]
	family, err := tokenFamily(device)
	if err != nil {
		return relaycontract.DeviceResumeConfirmed{}, err
	}
	decision := relaycontract.DecideResumeCommit(family, input.AcceptedCredentialVersion, now)
	if strings.HasPrefix(string(decision), "reject-") {
		return relaycontract.DeviceResumeConfirmed{}, storeError(string(decision))
	}
	renewed := decision == relaycontract.ResumeCommitRenewCurrent
	resumeExpiresAt, err := number(device, "current_expires_at")
	if err != nil {
		return relaycontract.DeviceResumeConfirmed{}, err
	}
	renewalDue := resumeExpiresAt < now+relaycontract.RELAY_PROTOCOL_LIMITS.ResumeTTLMs-ResumeRenewalIntervalMs
	if renewed && renewalDue {
		// A failing renewal still answers the expiry the database holds, but must
		// stay visible: left failing, phones age toward re-pairing.
		renewedExpiry, renewErr := s.renewResume(ctx,
			RelayIdentity{UserID: input.UserID, RelayHostID: input.RelayHostID},
			input.RelayDeviceID, device, now)
		if renewErr != nil {
			if options.OnRenewalFailure != nil {
				options.OnRenewalFailure(renewErr)
			}
		} else {
			resumeExpiresAt = renewedExpiry
		}
	}
	s.ResumeAudit.Add(ResumeConfirmedAudit{
		UserID:        input.UserID,
		RelayHostID:   input.RelayHostID,
		RelayDeviceID: input.RelayDeviceID,
		Detail: ResumeConfirmedDetail{
			ReqID:       input.ReqID,
			BasisConnID: input.BasisConnID,
			Renewed:     renewed,
		},
	})
	currentVersion, err := number(device, "current_version")
	if err != nil {
		return relaycontract.DeviceResumeConfirmed{}, err
	}
	graceExpiresAt, err := optionalNumber(device, "grace_expires_at")
	if err != nil {
		return relaycontract.DeviceResumeConfirmed{}, err
	}
	return relaycontract.DeviceResumeConfirmed{
		V:               1,
		ReqID:           input.ReqID,
		CurrentVersion:  currentVersion,
		AcceptedAs:      input.AcceptedAs,
		Renewed:         renewed,
		ResumeExpiresAt: resumeExpiresAt,
		GraceExpiresAt:  graceExpiresAt,
	}, nil
}

// renewResume guards against revoke/install since the read; on no-op it keeps
// the expiry read, which the database still holds.
func (s *RelayCredentialStore) renewResume(ctx context.Context, identity RelayIdentity, relayDeviceID string, device database.SqlRow, now int64) (int64, error) {
	renewedTo := now + relaycontract.RELAY_PROTOCOL_LIMITS.ResumeTTLMs
	currentVersion, err := number(device, "current_version")
	if err != nil {
		return 0, err
	}
	currentHash, err := stringField(device, "current_hash")
	if err != nil {
		return 0, err
	}
	rows, err := s.database.Query(ctx,
		`UPDATE relay_devices SET current_expires_at = ?, updated_at = ?
       WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?
         AND current_version = ? AND current_hash = ? AND revoked_at IS NULL
         AND current_expires_at < ?
       RETURNING current_expires_at`,
		[]any{
			renewedTo, now, identity.UserID, identity.RelayHostID, relayDeviceID,
			currentVersion, currentHash,
			now + relaycontract.RELAY_PROTOCOL_LIMITS.ResumeTTLMs - ResumeRenewalIntervalMs,
		})
	if err != nil {
		return 0, err
	}
	if len(rows) > 0 {
		return number(rows[0], "current_expires_at")
	}
	return number(device, "current_expires_at")
}

// DeactivateBasis flips a connection basis inactive.
func (s *RelayCredentialStore) DeactivateBasis(ctx context.Context, basisConnID string) error {
	_, err := s.database.Query(ctx, `UPDATE relay_connection_bases SET active = ? WHERE basis_conn_id = ?`, []any{0, basisConnID})
	return err
}

// Revoke revokes a device credential and its invites.
func (s *RelayCredentialStore) Revoke(ctx context.Context, identity RelayIdentity, relayDeviceID string) error {
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		now := s.now()
		if _, err := transaction.Query(ctx,
			`UPDATE relay_devices SET revoked_at = ?, updated_at = ?
         WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?`,
			[]any{now, now, identity.UserID, identity.RelayHostID, relayDeviceID}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_invites SET state = ?, updated_at = ?
         WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?`,
			[]any{"invalidated", now, identity.UserID, identity.RelayHostID, relayDeviceID}); err != nil {
			return err
		}
		return s.auditWith(ctx, transaction, identity, relayDeviceID, "device-revoked", struct{}{})
	}, nil)
}

// ResolveResume resolves a resume token to its device.
func (s *RelayCredentialStore) ResolveResume(ctx context.Context, relayHostID, token string) (*DeviceIdentity, error) {
	return s.ResolveResumeHash(ctx, relayHostID, HashCredential(token))
}

// ResolveResumeHash resolves a resume token hash to its device.
func (s *RelayCredentialStore) ResolveResumeHash(ctx context.Context, relayHostID, tokenHash string) (*DeviceIdentity, error) {
	found, err := s.LookupResumeHash(ctx, relayHostID, tokenHash)
	if err != nil {
		return nil, err
	}
	if found.Outcome != ResumeLookupResume || found.Reservation == nil {
		return nil, nil
	}
	return &DeviceIdentity{UserID: found.Reservation.UserID, RelayDeviceID: found.Reservation.RelayDeviceID}, nil
}

// ValidateInviteForMove reports whether an invite may move a device.
func (s *RelayCredentialStore) ValidateInviteForMove(ctx context.Context, relayHostID, token string) (bool, error) {
	resolved, err := s.ResolveInviteForMove(ctx, relayHostID, token)
	if err != nil {
		return false, err
	}
	return resolved != nil, nil
}

// ResolveInviteForMove resolves a move invite token.
func (s *RelayCredentialStore) ResolveInviteForMove(ctx context.Context, relayHostID, token string) (*DeviceIdentity, error) {
	return s.ResolveInviteForMoveHash(ctx, relayHostID, HashCredential(token))
}

// ResolveInviteForMoveHash is read-only, like ResolveResumeHash: the relay edge
// answers the director's credential check with it.
func (s *RelayCredentialStore) ResolveInviteForMoveHash(ctx context.Context, relayHostID, tokenHash string) (*DeviceIdentity, error) {
	rows, err := s.database.Query(ctx,
		`SELECT user_id, relay_device_id, token_hash, state, attempt_count, max_attempts, expires_at
       FROM relay_invites WHERE relay_host_id = ? AND token_hash = ?`,
		[]any{relayHostID, tokenHash})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	invite := rows[0]
	storedHash, err := stringField(invite, "token_hash")
	if err != nil {
		return nil, err
	}
	state, err := stringField(invite, "state")
	if err != nil {
		return nil, err
	}
	attemptCount, err := number(invite, "attempt_count")
	if err != nil {
		return nil, err
	}
	maxAttempts, err := number(invite, "max_attempts")
	if err != nil {
		return nil, err
	}
	expiresAt, err := number(invite, "expires_at")
	if err != nil {
		return nil, err
	}
	valid := equalHash(storedHash, tokenHash) &&
		(state == "available" || state == "reserved" || state == "cooldown") &&
		attemptCount < maxAttempts &&
		expiresAt > s.now()
	if !valid {
		return nil, nil
	}
	userID, err := stringField(invite, "user_id")
	if err != nil {
		return nil, err
	}
	relayDeviceID, err := stringField(invite, "relay_device_id")
	if err != nil {
		return nil, err
	}
	return &DeviceIdentity{UserID: userID, RelayDeviceID: relayDeviceID}, nil
}

// ConsumeRate increments a rate window, failing when over the limit.
func (s *RelayCredentialStore) ConsumeRate(ctx context.Context, input ConsumeRateInput) error {
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		return s.consumeRateWith(ctx, transaction, input.ScopeKey, input.Kind, input.Limit, input.WindowMs, s.now())
	}, nil)
}

// Cleanup runs the periodic expiry/retention maintenance.
func (s *RelayCredentialStore) Cleanup(ctx context.Context) error {
	now := s.now()
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if _, err := transaction.Query(ctx,
			`UPDATE relay_invites SET state = ?, reservation_id = NULL,
         reservation_expires_at = NULL, updated_at = ?
         WHERE expires_at <= ? AND state IN (?, ?, ?)`,
			[]any{"expired", now, now, "available", "reserved", "cooldown"}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_invites SET state = ?, reservation_id = NULL,
         reservation_expires_at = NULL, cooldown_until = ?, updated_at = ?
         WHERE state = ? AND reservation_expires_at <= ? AND expires_at > ?`,
			[]any{
				"cooldown", now + relaycontract.RELAY_PROTOCOL_LIMITS.InviteAttemptCooldownMs,
				now, "reserved", now, now,
			}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_connection_bases SET active = ? WHERE active = ? AND deadline <= ?`,
			[]any{0, 1, now}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_direct_authorizations SET consumed_at = ?
         WHERE consumed_at IS NULL AND deadline <= ?`,
			[]any{now, now}); err != nil {
			return err
		}
		_, err := transaction.Query(ctx,
			`DELETE FROM relay_rate_windows WHERE window_started_at < ?`,
			[]any{now - 24*60*60*1000})
		return err
	}, nil)
	if err != nil {
		return err
	}
	return s.reapSettledCredentials(ctx, now)
}

// reapSettledCredentials stays outside transition transactions so no reap
// holds locks across unrelated batch deletes.
func (s *RelayCredentialStore) reapSettledCredentials(ctx context.Context, now int64) error {
	if err := s.reapUnindexed(ctx,
		"relay_invites",
		"state IN (?, ?, ?) AND updated_at <= ?",
		[]any{"expired", "consumed", "invalidated", now - terminalInviteRetentionMs},
		now); err != nil {
		return err
	}
	// Use indexed active/deadline range to avoid scanning the drained heap; both
	// readers reject expired deadlines regardless of flag, so one-day-old bases
	// are unusable.
	if _, err := s.reapBatch(ctx, "relay_connection_bases", "active = ? AND deadline <= ?",
		[]any{0, now - inactiveAuthorizationRetentionMs}, nil); err != nil {
		return err
	}
	// consumed_at, not deadline: consumption is what settles this row, and it can
	// happen well before the deadline, so measuring from it retains the row for
	// the full window either way.
	if err := s.reapUnindexed(ctx,
		"relay_direct_authorizations",
		"consumed_at IS NOT NULL AND consumed_at <= ?",
		[]any{now - inactiveAuthorizationRetentionMs},
		now); err != nil {
		return err
	}
	if _, err := s.confirmResultReaper.Reap(ctx, s.database, []any{now - ConfirmResultRetentionMs}); err != nil {
		return err
	}
	// Ordered so the plan walks relay_audit_events_at from its oldest entry:
	// unordered, a LIMIT can plan as a sequential scan that rereads the retained
	// rows before reaching the old ones.
	if _, err := s.reapBatch(ctx, "relay_audit_events", "at <= ?",
		[]any{now - AuditEventRetentionMs}, new("at")); err != nil {
		return err
	}
	return nil
}

// reapUnindexed pauses before the delete, so an overlapping or failed reap
// waits too; only a full batch (a backlog) clears it.
func (s *RelayCredentialStore) reapUnindexed(ctx context.Context, table, predicate string, params []any, now int64) error {
	s.unindexedReapMu.Lock()
	if now < s.unindexedReapResumesAt[table] {
		s.unindexedReapMu.Unlock()
		return nil
	}
	s.unindexedReapResumesAt[table] = now + unindexedReapPauseMs
	s.unindexedReapMu.Unlock()
	deleted, err := s.reapBatch(ctx, table, predicate, params, nil)
	if err != nil {
		return err
	}
	if deleted >= reapBatchRows {
		s.unindexedReapMu.Lock()
		delete(s.unindexedReapResumesAt, table)
		s.unindexedReapMu.Unlock()
	}
	return nil
}

// reapBatch deletes a bounded batch by physical row address; PostgreSQL
// ANY(TID array) guarantees a TID scan, while IN can hash-join a full heap scan.
func (s *RelayCredentialStore) reapBatch(ctx context.Context, table, predicate string, params []any, orderBy *string) (int64, error) {
	sqlite := s.database.Dialect() == "sqlite"
	address := "ctid"
	if sqlite {
		address = "rowid"
	}
	order := ""
	if orderBy != nil {
		order = "ORDER BY " + *orderBy + " "
	}
	batch := fmt.Sprintf("SELECT %s FROM %s WHERE %s %sLIMIT %d", address, table, predicate, order, reapBatchRows)
	var rows []database.SqlRow
	var err error
	if sqlite {
		rows, err = s.database.Query(ctx,
			fmt.Sprintf(`DELETE FROM %s WHERE rowid IN (%s)`, table, batch), params)
	} else {
		rows, err = s.database.Query(ctx,
			fmt.Sprintf(`DELETE FROM %s WHERE ctid = ANY(ARRAY(%s))`, table, batch), params)
	}
	if err != nil {
		return 0, err
	}
	return Changes(rows), nil
}

func (s *RelayCredentialStore) validateInstallAuthorization(ctx context.Context, transaction database.RelayDatabase, input InstallInput, now int64) (*string, error) {
	if input.Authorization.Mode == AuthorizationModeRelayBasis {
		rows, err := transaction.Query(ctx,
			`SELECT * FROM relay_connection_bases WHERE basis_conn_id = ?`,
			[]any{input.Authorization.BasisConnID})
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			return nil, storeError("invalid_relay_basis")
		}
		basis := rows[0]
		storedUser, err := stringField(basis, "user_id")
		if err != nil {
			return nil, err
		}
		storedHost, err := stringField(basis, "relay_host_id")
		if err != nil {
			return nil, err
		}
		storedDevice, err := stringField(basis, "relay_device_id")
		if err != nil {
			return nil, err
		}
		storedKind, err := stringField(basis, "credential_kind")
		if err != nil {
			return nil, err
		}
		storedGeneration, err := number(basis, "owning_control_generation")
		if err != nil {
			return nil, err
		}
		active, err := number(basis, "active")
		if err != nil {
			return nil, err
		}
		deadline, err := number(basis, "deadline")
		if err != nil {
			return nil, err
		}
		if storedUser != input.UserID ||
			storedHost != input.RelayHostID ||
			storedDevice != input.RelayDeviceID ||
			storedKind != CredentialKindInvite ||
			storedGeneration != input.OwningControlGeneration ||
			active != 1 ||
			deadline < now {
			return nil, storeError("invalid_relay_basis")
		}
		inviteTokenHash, err := stringField(basis, "invite_token_hash")
		if err != nil {
			return nil, err
		}
		return &inviteTokenHash, nil
	}
	rows, err := transaction.Query(ctx,
		`SELECT * FROM relay_direct_authorizations WHERE direct_auth_id = ?`,
		[]any{input.Authorization.DirectAuthID})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, storeError("invalid_direct_authorization")
	}
	direct := rows[0]
	storedUser, err := stringField(direct, "user_id")
	if err != nil {
		return nil, err
	}
	storedHost, err := stringField(direct, "relay_host_id")
	if err != nil {
		return nil, err
	}
	storedDevice, err := stringField(direct, "relay_device_id")
	if err != nil {
		return nil, err
	}
	storedGeneration, err := number(direct, "owning_control_generation")
	if err != nil {
		return nil, err
	}
	deadline, err := number(direct, "deadline")
	if err != nil {
		return nil, err
	}
	consumedAt, err := optionalNumber(direct, "consumed_at")
	if err != nil {
		return nil, err
	}
	if storedUser != input.UserID ||
		storedHost != input.RelayHostID ||
		storedDevice != input.RelayDeviceID ||
		storedGeneration != input.OwningControlGeneration ||
		deadline < now ||
		consumedAt != nil {
		return nil, storeError("invalid_direct_authorization")
	}
	if _, err := transaction.Query(ctx,
		`UPDATE relay_direct_authorizations SET consumed_at = ? WHERE direct_auth_id = ?`,
		[]any{now, input.Authorization.DirectAuthID}); err != nil {
		return nil, err
	}
	return nil, nil
}

func (s *RelayCredentialStore) consumeRateWith(ctx context.Context, transaction database.RelayDatabase, scopeKey, kind string, limit, windowMs, now int64) error {
	windowStartedAt := (now / windowMs) * windowMs
	rows, err := transaction.Query(ctx,
		`INSERT INTO relay_rate_windows
       (scope_key, window_kind, window_started_at, count) VALUES (?, ?, ?, ?)
       ON CONFLICT (scope_key, window_kind, window_started_at) DO UPDATE
       SET count = relay_rate_windows.count + 1 RETURNING count`,
		[]any{scopeKey, kind, windowStartedAt, 1})
	if err != nil {
		return err
	}
	count, err := number(rows[0], "count")
	if err != nil {
		return err
	}
	if count > limit {
		return storeError("rate_limit_exceeded")
	}
	return nil
}

type inviteCreatedDetail struct {
	ExpiresAt int64 `json:"expiresAt"`
}

type credentialInstalledDetail struct {
	ReqID             string `json:"reqId"`
	AuthorizationMode string `json:"authorizationMode"`
	CurrentVersion    int64  `json:"currentVersion"`
}

func (s *RelayCredentialStore) auditWith(ctx context.Context, transaction database.RelayDatabase, identity RelayIdentity, relayDeviceID, eventType string, detail any) error {
	var device any
	if relayDeviceID != "" {
		device = relayDeviceID
	}
	_, err := transaction.Query(ctx,
		`INSERT INTO relay_audit_events
       (id, at, type, user_id, relay_host_id, relay_device_id, detail_json)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
		[]any{
			randomUUID(), s.now(), eventType, identity.UserID, identity.RelayHostID,
			device, jsonString(detail),
		})
	return err
}
