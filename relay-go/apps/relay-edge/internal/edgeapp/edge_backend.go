package edgeapp

// Port of cloud/apps/relay-edge/src/edge-backend.ts, edge-database.ts and
// verify.ts.

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"regexp"
	"strings"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// ResumeLookup mirrors ResumeLookup.
type ResumeLookup struct {
	Outcome     string
	Reservation *CredentialReservation
}

// EdgeBackend is what the edge needs from the relay database.
type EdgeBackend interface {
	VerifyAssignment(userID, relayHostID string, assignmentEpoch int64) (bool, error)
	AssignedElsewhere(userID, relayHostID string) (bool, error)
	LookupResume(relayHostID, token string) (ResumeLookup, error)
	ReserveCredential(relayHostID, token string) (*CredentialReservation, error)
	FailReservation(reservation CredentialReservation) error
	RecordConnectionBasis(reservation CredentialReservation, basisConnID string, generation, deadline int64) error
	DeactivateBasis(basisConnID string) error
	CreateInvite(identity RelayIdentity, relayDeviceID string) (CreatedInvite, error)
	RecordDirectAuthorization(identity RelayIdentity, relayDeviceID, directAuthID string, generation, deadline int64) error
	InstallCredential(input InstallInput) (*relaycontract.DeviceCredentialInstalled, error)
	InstallStatus(identity RelayIdentity, relayDeviceID, reqID string) (*relaycontract.DeviceCredentialInstalled, error)
	ConfirmResume(identity RelayIdentity, reqID, basisConnID string, generation int64) (*relaycontract.DeviceResumeConfirmed, error)
	Revoke(identity RelayIdentity, relayDeviceID string) error
}

// AssignmentSource is where hello and the missing-seat answer read placement.
type AssignmentSource interface {
	VerifyAssignment(userID, relayHostID string, assignmentEpoch int64) (bool, error)
	AssignedElsewhere(userID, relayHostID string) (bool, error)
}

type postgresAssignments struct {
	database RelayDatabase
	cellID   string
}

func (p *postgresAssignments) VerifyAssignment(userID, relayHostID string, assignmentEpoch int64) (bool, error) {
	rows, err := p.database.Query(context.Background(),
		"SELECT cell_id, assignment_epoch FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?",
		[]any{userID, relayHostID})
	if err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, nil
	}
	return stringValue(rows[0]["cell_id"]) == p.cellID && numberValue(rows[0]["assignment_epoch"]) == assignmentEpoch, nil
}

func (p *postgresAssignments) AssignedElsewhere(userID, relayHostID string) (bool, error) {
	rows, err := p.database.Query(context.Background(),
		"SELECT cell_id FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?",
		[]any{userID, relayHostID})
	if err != nil {
		return false, err
	}
	return len(rows) > 0 && stringValue(rows[0]["cell_id"]) != p.cellID, nil
}

type storeBackend struct {
	store       *RelayCredentialStore
	assignments AssignmentSource
}

func newStoreBackend(db RelayDatabase, assignments AssignmentSource) *storeBackend {
	return &storeBackend{store: NewRelayCredentialStore(db, nil), assignments: assignments}
}

func (b *storeBackend) VerifyAssignment(userID, relayHostID string, assignmentEpoch int64) (bool, error) {
	return b.assignments.VerifyAssignment(userID, relayHostID, assignmentEpoch)
}

func (b *storeBackend) AssignedElsewhere(userID, relayHostID string) (bool, error) {
	return b.assignments.AssignedElsewhere(userID, relayHostID)
}

func (b *storeBackend) LookupResume(relayHostID, token string) (ResumeLookup, error) {
	result, err := b.store.LookupResume(context.Background(), relayHostID, token)
	if err != nil {
		return ResumeLookup{}, err
	}
	return ResumeLookup{Outcome: result.Outcome, Reservation: result.Reservation}, nil
}

func (b *storeBackend) ReserveCredential(relayHostID, token string) (*CredentialReservation, error) {
	return b.store.ReserveCredential(context.Background(), relayHostID, token)
}

func (b *storeBackend) FailReservation(reservation CredentialReservation) error {
	return b.store.FailReservation(context.Background(), reservation)
}

func (b *storeBackend) RecordConnectionBasis(reservation CredentialReservation, basisConnID string, generation, deadline int64) error {
	input := ConnectionBasisInput{CredentialReservation: reservation, BasisConnID: basisConnID, OwningControlGeneration: generation, Deadline: deadline}
	return b.store.RecordConnectionBasis(context.Background(), input)
}

func (b *storeBackend) DeactivateBasis(basisConnID string) error {
	return b.store.DeactivateBasis(context.Background(), basisConnID)
}

func (b *storeBackend) CreateInvite(identity RelayIdentity, relayDeviceID string) (CreatedInvite, error) {
	return b.store.CreateInvite(context.Background(), identity, relayDeviceID)
}

func (b *storeBackend) RecordDirectAuthorization(identity RelayIdentity, relayDeviceID, directAuthID string, generation, deadline int64) error {
	return b.store.RecordDirectAuthorization(context.Background(), DirectAuthorizationInput{
		RelayIdentity: identity, RelayDeviceID: relayDeviceID, DirectAuthID: directAuthID,
		OwningControlGeneration: generation, Deadline: deadline,
	})
}

func (b *storeBackend) InstallCredential(input InstallInput) (*relaycontract.DeviceCredentialInstalled, error) {
	return b.store.InstallCredential(context.Background(), input)
}

func (b *storeBackend) InstallStatus(identity RelayIdentity, relayDeviceID, reqID string) (*relaycontract.DeviceCredentialInstalled, error) {
	return b.store.InstallStatus(context.Background(), InstallStatusInput{RelayIdentity: identity, RelayDeviceID: relayDeviceID, ReqID: reqID})
}

func (b *storeBackend) ConfirmResume(identity RelayIdentity, reqID, basisConnID string, generation int64) (*relaycontract.DeviceResumeConfirmed, error) {
	return b.store.ConfirmResume(context.Background(), ConfirmResumeInput{
		RelayIdentity: identity, ReqID: reqID, BasisConnID: basisConnID, OwningControlGeneration: generation,
	})
}

func (b *storeBackend) Revoke(identity RelayIdentity, relayDeviceID string) error {
	return b.store.Revoke(context.Background(), identity, relayDeviceID)
}

type spikeBackend struct{ env *Env }

func (b *spikeBackend) VerifyAssignment(string, string, int64) (bool, error) { return true, nil }
func (b *spikeBackend) AssignedElsewhere(string, string) (bool, error)       { return false, nil }

func (b *spikeBackend) LookupResume(relayHostID, token string) (ResumeLookup, error) {
	digest := sha256.Sum256([]byte(token))
	hash := b64url(digest[:])
	for _, entry := range strings.Split(b.env.SpikeResumeTokenHashes, ",") {
		parts := strings.Split(entry, ":")
		if len(parts) < 3 {
			continue
		}
		kind, relayDeviceID, expected := parts[0], parts[1], parts[2]
		if expected == "" || len(expected) != len(hash) {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(hash), []byte(expected)) != 1 {
			continue
		}
		now := nowMs()
		reservation := &CredentialReservation{
			RelayIdentity:  RelayIdentity{UserID: "", RelayHostID: relayHostID},
			RelayDeviceID:  relayDeviceID,
			CredentialKind: CredentialKindInvite,
			TokenHash:      hash,
			ReservationID:  randomUUID(),
			LeaseExpiresAt: now + relaycontract.RELAY_PROTOCOL_LIMITS.HostAttachDeadlineMs,
		}
		if kind != "invite" {
			reservation.CredentialKind = CredentialKindResume
			version := int64(1)
			acceptedAs := AcceptedAsCurrent
			resumeExpiresAt := now + relaycontract.RELAY_PROTOCOL_LIMITS.ResumeTTLMs
			reservation.AcceptedCredentialVersion = &version
			reservation.AcceptedAs = &acceptedAs
			reservation.ResumeExpiresAt = &resumeExpiresAt
		}
		return ResumeLookup{Outcome: ResumeLookupResume, Reservation: reservation}, nil
	}
	return ResumeLookup{Outcome: ResumeLookupNone}, nil
}

func (b *spikeBackend) ReserveCredential(string, string) (*CredentialReservation, error) {
	return nil, nil
}
func (b *spikeBackend) FailReservation(CredentialReservation) error { return nil }
func (b *spikeBackend) RecordConnectionBasis(CredentialReservation, string, int64, int64) error {
	return nil
}
func (b *spikeBackend) DeactivateBasis(string) error { return nil }
func (b *spikeBackend) CreateInvite(RelayIdentity, string) (CreatedInvite, error) {
	return CreatedInvite{}, &RelayStoreError{Code: "unsupported"}
}
func (b *spikeBackend) RecordDirectAuthorization(RelayIdentity, string, string, int64, int64) error {
	return &RelayStoreError{Code: "unsupported"}
}
func (b *spikeBackend) InstallCredential(InstallInput) (*relaycontract.DeviceCredentialInstalled, error) {
	return nil, &RelayStoreError{Code: "unsupported"}
}
func (b *spikeBackend) InstallStatus(RelayIdentity, string, string) (*relaycontract.DeviceCredentialInstalled, error) {
	return nil, &RelayStoreError{Code: "unsupported"}
}
func (b *spikeBackend) ConfirmResume(RelayIdentity, string, string, int64) (*relaycontract.DeviceResumeConfirmed, error) {
	return nil, &RelayStoreError{Code: "unsupported"}
}
func (b *spikeBackend) Revoke(RelayIdentity, string) error {
	return &RelayStoreError{Code: "unsupported"}
}

// EdgeBackend builds the backend for the configured mode.
func (env *Env) EdgeBackend(objectStore *ObjectStore) (EdgeBackend, error) {
	config, err := env.EdgeConfig()
	if err != nil {
		return nil, err
	}
	switch config.Backend {
	case backendSpike:
		return &spikeBackend{env: env}, nil
	case backendObject:
		if objectStore == nil {
			return nil, errors.New("relay_edge_object_store_missing")
		}
		return newStoreBackend(objectStore.database, objectStore), nil
	default:
		db, err := OpenPostgresDatabaseObserved(context.Background(), env.Hyperdrive, func(ms int64, outcome string) {
			metric(env, metricDBOp, float64(ms), outcome, nil, "", "")
		})
		if err != nil {
			return nil, err
		}
		return newStoreBackend(db, &postgresAssignments{database: db, cellID: config.CellID}), nil
	}
}

// VerifiesHere reports whether this object answers for the host at all.
func verifiesHere(store *ObjectStore, cellID, relayHostID string) (bool, error) {
	assignment, err := store.assignmentStrict()
	if err != nil {
		return false, err
	}
	frozen, err := store.frozenStrict(nowMs())
	if err != nil {
		return false, err
	}
	return assignment != nil && assignment.RelayHostID == relayHostID && assignment.CellID == cellID && !frozen, nil
}

// VerifyCredential checks one phone credential against the host's own store.
// A database failure is returned so callers answer 503/4429, never 401.
func verifyCredential(store *ObjectStore, cellID string, body VerifyBody) (VerifyResult, error) {
	assignment, err := store.assignmentStrict()
	if err != nil {
		return VerifyResult{}, err
	}
	if assignment == nil {
		return VerifyResult{Outcome: "not_here"}, nil
	}
	here, err := verifiesHere(store, cellID, body.RelayHostID)
	if err != nil {
		return VerifyResult{}, err
	}
	if !here {
		return VerifyResult{Outcome: "not_here"}, nil
	}
	credentialsStore := NewRelayCredentialStore(store.database, nil)
	var found *DeviceIdentity
	if body.Kind == "invite" {
		found, err = credentialsStore.ResolveInviteForMoveHash(context.Background(), body.RelayHostID, body.TokenHash)
	} else {
		found, err = credentialsStore.ResolveResumeHash(context.Background(), body.RelayHostID, body.TokenHash)
	}
	if err != nil {
		return VerifyResult{}, err
	}
	if found == nil || found.UserID != assignment.UserID {
		return VerifyResult{Outcome: "none"}, nil
	}
	return VerifyResult{Outcome: "verified", UserID: found.UserID, RelayDeviceID: found.RelayDeviceID, AssignmentEpoch: assignment.AssignmentEpoch}, nil
}

var controlSlug = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// ControlErrorCode maps a command failure to the cells' control-error code.
func controlErrorCode(err error) string {
	var storeError *RelayStoreError
	if errors.As(err, &storeError) {
		return storeError.Code
	}
	message := ""
	if err != nil {
		message = err.Error()
	}
	if errors.Is(err, errSchema) {
		return "control_operation_failed"
	}
	if controlSlug.MatchString(message) && message != "database_unavailable" {
		return message
	}
	if isDatabaseTransient(err) {
		return "database_transient"
	}
	return "control_operation_failed"
}

func isDatabaseTransient(err error) bool {
	if err == nil {
		return false
	}
	var edgeError *EdgeDatabaseError
	if errors.As(err, &edgeError) {
		return true
	}
	var sqlState interface{ SQLState() string }
	if errors.As(err, &sqlState) {
		switch sqlState.SQLState() {
		case "40P01", "40001", "55P03", "57014", "53300", "57P03", "08000", "08001", "08003", "08006", "57P01", "57P02", "25P03":
			return true
		}
	}
	for _, state := range []string{"40P01", "40001", "55P03", "57014", "53300", "57P03", "08000", "08001", "08003", "08006", "57P01", "57P02", "25P03", "ECONNRESET", "EPIPE", "ECONNREFUSED"} {
		if strings.Contains(err.Error(), state) {
			return true
		}
	}
	return transientMessagePattern.MatchString(err.Error())
}

var transientMessagePattern = regexp.MustCompile(`(?i)^(Connection terminated|timeout|connect)`)
