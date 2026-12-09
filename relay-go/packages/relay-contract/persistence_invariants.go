package relaycontract

// Port of cloud/packages/relay-contract/src/persistence-invariants.ts.

import "errors"

// InviteState is the state of an invite row.
type InviteState string

const (
	InviteStateAvailable   InviteState = "available"
	InviteStateReserved    InviteState = "reserved"
	InviteStateCooldown    InviteState = "cooldown"
	InviteStateConsumed    InviteState = "consumed"
	InviteStateExpired     InviteState = "expired"
	InviteStateInvalidated InviteState = "invalidated"
)

// InviteStates mirrors INVITE_STATE.
type InviteStates struct {
	AVAILABLE   InviteState
	RESERVED    InviteState
	COOLDOWN    InviteState
	CONSUMED    InviteState
	EXPIRED     InviteState
	INVALIDATED InviteState
}

// INVITE_STATE mirrors the TS constant object.
var INVITE_STATE = InviteStates{
	AVAILABLE:   InviteStateAvailable,
	RESERVED:    InviteStateReserved,
	COOLDOWN:    InviteStateCooldown,
	CONSUMED:    InviteStateConsumed,
	EXPIRED:     InviteStateExpired,
	INVALIDATED: InviteStateInvalidated,
}

func validInviteState(value string) bool {
	switch InviteState(value) {
	case InviteStateAvailable, InviteStateReserved, InviteStateCooldown,
		InviteStateConsumed, InviteStateExpired, InviteStateInvalidated:
		return true
	}
	return false
}

// InviteRecord is a durable invite record.
type InviteRecord struct {
	RelayDeviceID        string
	TokenHash            string
	State                InviteState
	AttemptCount         int64
	MaxAttempts          int64
	ExpiresAt            int64
	ReservationID        *string
	ReservationExpiresAt *int64
	CooldownUntil        *int64
}

// ParseInviteRecord parses InviteRecordSchema, including its reserved/cooldown
// refinements.
func ParseInviteRecord(raw []byte) (InviteRecord, error) {
	var out InviteRecord
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown(
		"relayDeviceId", "tokenHash", "state", "attemptCount", "maxAttempts", "expiresAt",
		"reservationId", "reservationExpiresAt", "cooldownUntil",
	); err != nil {
		return out, err
	}
	if out.RelayDeviceID, err = obj.requiredString("relayDeviceId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.TokenHash, err = obj.requiredString("tokenHash", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	state, err := obj.requiredString("state", func(value string) error {
		if !validInviteState(value) {
			return errors.New("invalid invite state")
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	out.State = InviteState(state)
	if out.AttemptCount, err = obj.requiredInt("attemptCount", validateNonNegativeInt); err != nil {
		return out, err
	}
	if out.MaxAttempts, err = obj.requiredInt("maxAttempts", validatePositiveInt); err != nil {
		return out, err
	}
	if out.ExpiresAt, err = obj.requiredInt("expiresAt", validateEpochMs); err != nil {
		return out, err
	}
	if reservationID, ok, err := obj.optionalString("reservationId", validateOpaqueID); err != nil {
		return out, err
	} else if ok {
		out.ReservationID = &reservationID
	}
	if reservationExpiresAt, ok, err := obj.optionalInt("reservationExpiresAt", validateEpochMs); err != nil {
		return out, err
	} else if ok {
		out.ReservationExpiresAt = &reservationExpiresAt
	}
	if cooldownUntil, ok, err := obj.optionalInt("cooldownUntil", validateEpochMs); err != nil {
		return out, err
	} else if ok {
		out.CooldownUntil = &cooldownUntil
	}
	if out.State == InviteStateReserved && (out.ReservationID == nil || out.ReservationExpiresAt == nil) {
		return out, errors.New("reserved invite requires a lease")
	}
	if out.State == InviteStateCooldown && out.CooldownUntil == nil {
		return out, errors.New("cooldown invite requires cooldownUntil")
	}
	return out, nil
}

// InviteEvent is the sealed union of invite transition events.
type InviteEvent interface {
	inviteEventType() string
}

// InviteReserveEvent reserves an invite.
type InviteReserveEvent struct {
	ReservationID        string
	ReservationExpiresAt int64
}

func (InviteReserveEvent) inviteEventType() string { return "reserve" }

// InviteAttachFailedEvent records a failed attach.
type InviteAttachFailedEvent struct{ CooldownUntil int64 }

func (InviteAttachFailedEvent) inviteEventType() string { return "attach-failed" }

// InviteLeaseExpiredEvent records an expired reservation lease.
type InviteLeaseExpiredEvent struct{ CooldownUntil int64 }

func (InviteLeaseExpiredEvent) inviteEventType() string { return "lease-expired" }

// InviteProvisionCommittedEvent records a committed provision.
type InviteProvisionCommittedEvent struct{}

func (InviteProvisionCommittedEvent) inviteEventType() string { return "provision-committed" }

// InviteDirectInstallCommittedEvent records a committed direct install.
type InviteDirectInstallCommittedEvent struct{}

func (InviteDirectInstallCommittedEvent) inviteEventType() string { return "direct-install-committed" }

// InviteTransactionRollbackEvent rolls a transaction back.
type InviteTransactionRollbackEvent struct{}

func (InviteTransactionRollbackEvent) inviteEventType() string { return "transaction-rollback" }

// InviteCleanupEvent runs invite cleanup.
type InviteCleanupEvent struct{}

func (InviteCleanupEvent) inviteEventType() string { return "cleanup" }

func withoutLease(invite InviteRecord) InviteRecord {
	invite.ReservationID = nil
	invite.ReservationExpiresAt = nil
	return invite
}

// TransitionInvite applies an invite event at now.
func TransitionInvite(invite InviteRecord, event InviteEvent, now int64) InviteRecord {
	if event == nil {
		return invite
	}
	switch typed := event.(type) {
	case InviteTransactionRollbackEvent:
		return invite
	case InviteDirectInstallCommittedEvent:
		next := withoutLease(invite)
		next.State = InviteStateInvalidated
		return next
	case InviteProvisionCommittedEvent:
		next := withoutLease(invite)
		next.State = InviteStateConsumed
		return next
	case InviteCleanupEvent:
		if now >= invite.ExpiresAt {
			next := withoutLease(invite)
			next.State = InviteStateExpired
			return next
		}
		if invite.State == InviteStateReserved && invite.ReservationExpiresAt != nil && now >= *invite.ReservationExpiresAt {
			state := InviteStateCooldown
			if invite.AttemptCount >= invite.MaxAttempts {
				state = InviteStateInvalidated
			}
			next := withoutLease(invite)
			next.State = state
			cooldownUntil := now
			next.CooldownUntil = &cooldownUntil
			return next
		}
		return invite
	case InviteReserveEvent:
		available := invite.State == InviteStateAvailable ||
			(invite.State == InviteStateCooldown && cooldownValue(invite) <= now)
		if !available || now >= invite.ExpiresAt || invite.AttemptCount >= invite.MaxAttempts {
			return invite
		}
		next := invite
		next.State = InviteStateReserved
		next.AttemptCount = invite.AttemptCount + 1
		reservationID := typed.ReservationID
		reservationExpiresAt := typed.ReservationExpiresAt
		next.ReservationID = &reservationID
		next.ReservationExpiresAt = &reservationExpiresAt
		next.CooldownUntil = nil
		return next
	case InviteAttachFailedEvent:
		if invite.State != InviteStateReserved {
			return invite
		}
		return cooldownAfterFailedAttempt(invite, typed.CooldownUntil)
	case InviteLeaseExpiredEvent:
		if invite.State != InviteStateReserved {
			return invite
		}
		return cooldownAfterFailedAttempt(invite, typed.CooldownUntil)
	}
	return invite
}

func cooldownValue(invite InviteRecord) int64 {
	if invite.CooldownUntil == nil {
		return 0
	}
	return *invite.CooldownUntil
}

func cooldownAfterFailedAttempt(invite InviteRecord, cooldownUntil int64) InviteRecord {
	state := InviteStateCooldown
	if invite.AttemptCount >= invite.MaxAttempts {
		state = InviteStateInvalidated
	}
	next := withoutLease(invite)
	next.State = state
	until := cooldownUntil
	next.CooldownUntil = &until
	return next
}

// PAIRING_RECOVERY_MATRIX mirrors the pairing recovery matrix.
var PAIRING_RECOVERY_MATRIX = []string{
	"direct-commit-ack",
	"direct-commit-response-lost",
	"direct-no-commit-invite-fallback",
	"late-direct-versus-invite-global-key",
}

// CredentialInstallIdentity is the install idempotency identity.
type CredentialInstallIdentity struct {
	UserID        string
	RelayHostID   string
	RelayDeviceID string
	ReqID         string
}

// ParseCredentialInstallIdentity parses CredentialInstallIdentitySchema.
func ParseCredentialInstallIdentity(raw []byte) (CredentialInstallIdentity, error) {
	var out CredentialInstallIdentity
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("userId", "relayHostId", "relayDeviceId", "reqId"); err != nil {
		return out, err
	}
	if out.UserID, err = obj.requiredString("userId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.RelayHostID, err = obj.requiredString("relayHostId", validateRelayHostID); err != nil {
		return out, err
	}
	if out.RelayDeviceID, err = obj.requiredString("relayDeviceId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.ReqID, err = obj.requiredString("reqId", validateOpaqueID); err != nil {
		return out, err
	}
	return out, nil
}

// InstallStatus values mirror INSTALL_STATUS.
type InstallStatus string

const (
	InstallStatusNotFound  InstallStatus = "not-found"
	InstallStatusCommitted InstallStatus = "committed"
)

// InstallStatuses mirrors INSTALL_STATUS.
type InstallStatuses struct {
	NOT_FOUND InstallStatus
	COMMITTED InstallStatus
}

// INSTALL_STATUS mirrors the TS constant object.
var INSTALL_STATUS = InstallStatuses{
	NOT_FOUND: InstallStatusNotFound,
	COMMITTED: InstallStatusCommitted,
}

// InstallTransactionContract mirrors INSTALL_TRANSACTION_CONTRACT.
type InstallTransactionContract struct {
	IdempotencyKeyFields  []string
	TransactionDeadlineMs int64
	LockAttemptTimeoutMs  int64
	MaxDeadlockRetries    int64
	AtomicEffects         []string
}

// INSTALL_TRANSACTION_CONTRACT mirrors the TS constant object.
var INSTALL_TRANSACTION_CONTRACT = InstallTransactionContract{
	IdempotencyKeyFields:  []string{"userId", "relayHostId", "relayDeviceId", "reqId"},
	TransactionDeadlineMs: 10 * 1000,
	LockAttemptTimeoutMs:  2 * 1000,
	MaxDeadlockRetries:    3,
	AtomicEffects:         []string{"idempotency-result", "token-family", "affected-invites"},
}

// NextCredentialVersion mirrors nextCredentialVersion.
func NextCredentialVersion(currentVersion *int64) int64 {
	if currentVersion == nil {
		return 1
	}
	return *currentVersion + 1
}

// TokenFamily is the durable resume-token family.
type TokenFamily struct {
	CurrentVersion   int64
	CurrentHash      string
	CurrentExpiresAt int64
	GraceVersion     *int64
	GraceHash        *string
	GraceExpiresAt   *int64
	RevokedAt        *int64
}

// ParseTokenFamily parses TokenFamilySchema, including the all-or-nothing
// grace-field and grace-precedes-current refinements.
func ParseTokenFamily(raw []byte) (TokenFamily, error) {
	var out TokenFamily
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown(
		"currentVersion", "currentHash", "currentExpiresAt", "graceVersion", "graceHash",
		"graceExpiresAt", "revokedAt",
	); err != nil {
		return out, err
	}
	if out.CurrentVersion, err = obj.requiredInt("currentVersion", validatePositiveInt); err != nil {
		return out, err
	}
	if out.CurrentHash, err = obj.requiredString("currentHash", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.CurrentExpiresAt, err = obj.requiredInt("currentExpiresAt", validateEpochMs); err != nil {
		return out, err
	}
	if graceVersion, ok, err := obj.optionalInt("graceVersion", validatePositiveInt); err != nil {
		return out, err
	} else if ok {
		out.GraceVersion = &graceVersion
	}
	if graceHash, ok, err := obj.optionalString("graceHash", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	} else if ok {
		out.GraceHash = &graceHash
	}
	if graceExpiresAt, ok, err := obj.optionalInt("graceExpiresAt", validateEpochMs); err != nil {
		return out, err
	} else if ok {
		out.GraceExpiresAt = &graceExpiresAt
	}
	if revokedAt, ok, err := obj.optionalInt("revokedAt", validateEpochMs); err != nil {
		return out, err
	} else if ok {
		out.RevokedAt = &revokedAt
	}
	gracePresent := 0
	if out.GraceVersion != nil {
		gracePresent++
	}
	if out.GraceHash != nil {
		gracePresent++
	}
	if out.GraceExpiresAt != nil {
		gracePresent++
	}
	if gracePresent != 0 && gracePresent != 3 {
		return out, errors.New("grace fields must be all present or absent")
	}
	if out.GraceVersion != nil && *out.GraceVersion >= out.CurrentVersion {
		return out, errors.New("grace version must precede current")
	}
	return out, nil
}

// ResumeCommitDecision is the resume commit decision enum.
type ResumeCommitDecision string

const (
	ResumeCommitRenewCurrent         ResumeCommitDecision = "renew-current"
	ResumeCommitReturnUnchangedGrace ResumeCommitDecision = "return-unchanged-grace"
	ResumeCommitRejectRetired        ResumeCommitDecision = "reject-retired"
	ResumeCommitRejectExpired        ResumeCommitDecision = "reject-expired"
	ResumeCommitRejectRevoked        ResumeCommitDecision = "reject-revoked"
)

// DecideResumeCommit mirrors decideResumeCommit.
func DecideResumeCommit(family TokenFamily, acceptedVersion int64, now int64) ResumeCommitDecision {
	if family.RevokedAt != nil && *family.RevokedAt <= now {
		return ResumeCommitRejectRevoked
	}
	if acceptedVersion == family.CurrentVersion {
		if family.CurrentExpiresAt > now {
			return ResumeCommitRenewCurrent
		}
		return ResumeCommitRejectExpired
	}
	if family.GraceVersion != nil && acceptedVersion == *family.GraceVersion {
		graceExpiresAt := int64(0)
		if family.GraceExpiresAt != nil {
			graceExpiresAt = *family.GraceExpiresAt
		}
		if graceExpiresAt > now {
			return ResumeCommitReturnUnchangedGrace
		}
		return ResumeCommitRejectExpired
	}
	return ResumeCommitRejectRetired
}
