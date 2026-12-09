package credentials_test

// Port of cloud/apps/relay/src/credentials/credential-store.test.ts.

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/credentials"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

var identity = credentials.RelayIdentity{UserID: "user-1", RelayHostID: "abcdefghijklmnop"}

const relayDeviceID = "device-1"

func inviteBasis(t *testing.T, store *credentials.RelayCredentialStore, generation int64) (*credentials.CredentialReservation, string) {
	t.Helper()
	invite, err := store.CreateInvite(context.Background(), identity, relayDeviceID)
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	reservation, err := store.ReserveCredential(context.Background(), identity.RelayHostID, invite.InviteToken)
	if err != nil {
		t.Fatalf("reserve invite: %v", err)
	}
	if reservation == nil {
		t.Fatal("invite did not reserve")
	}
	basisConnID := "basis-" + itoa(generation)
	if err := store.RecordConnectionBasis(context.Background(), credentials.ConnectionBasisInput{
		CredentialReservation:   *reservation,
		BasisConnID:             basisConnID,
		OwningControlGeneration: generation,
		Deadline:                reservation.LeaseExpiresAt,
	}); err != nil {
		t.Fatalf("record basis: %v", err)
	}
	return reservation, basisConnID
}

func itoa(value int64) string {
	return strconv.FormatInt(value, 10)
}

func openDatabase(t *testing.T) database.RelayDatabase {
	t.Helper()
	db, err := database.OpenInMemoryRelayDatabase(context.Background())
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func requireStoreError(t *testing.T, err error, code string) {
	t.Helper()
	var storeErr *credentials.RelayStoreError
	if !errors.As(err, &storeErr) || storeErr.Code != code {
		t.Fatalf("expected store error %q, got %v", code, err)
	}
}

func sqlNumber(t *testing.T, row database.SqlRow, field string) int64 {
	t.Helper()
	value, ok := row[field]
	if !ok {
		t.Fatalf("missing column %q in %v", field, row)
	}
	switch typed := value.(type) {
	case int64:
		return typed
	case int:
		return int64(typed)
	case int32:
		return int64(typed)
	case float64:
		return int64(typed)
	}
	t.Fatalf("column %q is not numeric: %#v", field, value)
	return 0
}

func TestValidatesDirectorMovesWithoutReservationAndEnforcesAccountGlobalMintRate(t *testing.T) {
	ctx := context.Background()
	db := openDatabase(t)
	store := credentials.NewRelayCredentialStore(db, func() int64 { return 100 })
	invite, err := store.CreateInvite(ctx, identity, relayDeviceID)
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	valid, err := store.ValidateInviteForMove(ctx, identity.RelayHostID, invite.InviteToken)
	if err != nil {
		t.Fatalf("validate invite: %v", err)
	}
	if !valid {
		t.Fatal("expected invite to validate")
	}
	rows, err := db.Query(ctx, `SELECT state, attempt_count FROM relay_invites WHERE token_hash = ?`,
		[]any{credentials.HashCredential(invite.InviteToken)})
	if err != nil {
		t.Fatalf("query invites: %v", err)
	}
	if len(rows) != 1 || rows[0]["state"] != "available" || sqlNumber(t, rows[0], "attempt_count") != 0 {
		t.Fatalf("unexpected invite row: %#v", rows)
	}
	for index := 1; index < 30; index++ {
		if _, err := store.CreateInvite(ctx, identity, "device-"+itoa(int64(index+1))); err != nil {
			t.Fatalf("create invite %d: %v", index, err)
		}
	}
	_, err = store.CreateInvite(ctx, identity, "device-over-limit")
	requireStoreError(t, err, "rate_limit_exceeded")
}

func TestSerializesRelayBasisAndAuthenticatedDirectUnderOneGlobalResult(t *testing.T) {
	ctx := context.Background()
	db := openDatabase(t)
	store := credentials.NewRelayCredentialStore(db, func() int64 { return 100 })
	_, basisConnID := inviteBasis(t, store, 1)
	if err := store.RecordDirectAuthorization(ctx, credentials.DirectAuthorizationInput{
		RelayIdentity:           identity,
		RelayDeviceID:           relayDeviceID,
		DirectAuthID:            "direct-1",
		OwningControlGeneration: 1,
		Deadline:                1_000,
	}); err != nil {
		t.Fatalf("record direct authorization: %v", err)
	}
	base := credentials.InstallInput{
		RelayIdentity:           identity,
		RelayDeviceID:           relayDeviceID,
		ReqID:                   "req-1",
		NewResumeTokenHash:      credentials.HashCredential("pending-resume"),
		OwningControlGeneration: 1,
	}
	var relay, direct *relaycontract.DeviceCredentialInstalled
	var wg sync.WaitGroup
	var relayErr, directErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		input := base
		input.Authorization = credentials.InstallAuthorization{Mode: credentials.AuthorizationModeRelayBasis, BasisConnID: basisConnID}
		relay, relayErr = store.InstallCredential(ctx, input)
	}()
	go func() {
		defer wg.Done()
		input := base
		input.Authorization = credentials.InstallAuthorization{Mode: credentials.AuthorizationModeAuthenticatedDirect, DirectAuthID: "direct-1"}
		direct, directErr = store.InstallCredential(ctx, input)
	}()
	wg.Wait()
	if relayErr != nil || directErr != nil {
		t.Fatalf("install errors: relay=%v direct=%v", relayErr, directErr)
	}
	if !reflect.DeepEqual(relay, direct) {
		t.Fatalf("expected one global result: relay=%#v direct=%#v", relay, direct)
	}
	if relay.CurrentVersion != 1 {
		t.Fatalf("expected current version 1, got %d", relay.CurrentVersion)
	}
	status, err := store.InstallStatus(ctx, credentials.InstallStatusInput{
		RelayIdentity: identity,
		RelayDeviceID: relayDeviceID,
		ReqID:         "req-1",
	})
	if err != nil {
		t.Fatalf("install status: %v", err)
	}
	if !reflect.DeepEqual(status, relay) {
		t.Fatalf("expected stored result: status=%#v relay=%#v", status, relay)
	}
	devices, err := db.Query(ctx, `SELECT * FROM relay_devices`, nil)
	if err != nil {
		t.Fatalf("query devices: %v", err)
	}
	if len(devices) != 1 {
		t.Fatalf("expected one device, got %d", len(devices))
	}
}

type faultInjectingDatabase struct {
	database.RelayDatabase
	failOn string
}

func (f faultInjectingDatabase) Transaction(ctx context.Context, operation func(context.Context, database.RelayDatabase) error, options *database.RelayTransactionOptions) error {
	return f.RelayDatabase.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		return operation(ctx, faultInjectingTransaction{RelayDatabase: transaction, failOn: f.failOn})
	}, options)
}

type faultInjectingTransaction struct {
	database.RelayDatabase
	failOn string
}

func (f faultInjectingTransaction) Query(ctx context.Context, sql string, params []any) ([]database.SqlRow, error) {
	if strings.Contains(sql, f.failOn) {
		return nil, errors.New("injected SQL failure")
	}
	return f.RelayDatabase.Query(ctx, sql, params)
}

func TestRollsBackTokenAndInviteEffectsWhenResultPersistenceFails(t *testing.T) {
	ctx := context.Background()
	db := openDatabase(t)
	normalStore := credentials.NewRelayCredentialStore(db, func() int64 { return 100 })
	reservation, basisConnID := inviteBasis(t, normalStore, 1)
	faultStore := credentials.NewRelayCredentialStore(faultInjectingDatabase{
		RelayDatabase: db,
		failOn:        "INSERT INTO relay_install_results",
	}, func() int64 { return 100 })
	input := credentials.InstallInput{
		RelayIdentity:           identity,
		RelayDeviceID:           relayDeviceID,
		ReqID:                   "req-fault",
		NewResumeTokenHash:      credentials.HashCredential("pending-resume"),
		OwningControlGeneration: 1,
		Authorization:           credentials.InstallAuthorization{Mode: credentials.AuthorizationModeRelayBasis, BasisConnID: basisConnID},
	}
	if _, err := faultStore.InstallCredential(ctx, input); err == nil || !strings.Contains(err.Error(), "injected SQL failure") {
		t.Fatalf("expected injected failure, got %v", err)
	}
	status, err := normalStore.InstallStatus(ctx, credentials.InstallStatusInput{
		RelayIdentity: identity,
		RelayDeviceID: relayDeviceID,
		ReqID:         "req-fault",
	})
	if err != nil {
		t.Fatalf("install status: %v", err)
	}
	if status != nil {
		t.Fatalf("expected no committed install, got %#v", status)
	}
	devices, err := db.Query(ctx, `SELECT * FROM relay_devices`, nil)
	if err != nil {
		t.Fatalf("query devices: %v", err)
	}
	if len(devices) != 0 {
		t.Fatalf("expected no devices, got %#v", devices)
	}
	invites, err := db.Query(ctx, `SELECT state FROM relay_invites WHERE token_hash = ?`, []any{reservation.TokenHash})
	if err != nil {
		t.Fatalf("query invites: %v", err)
	}
	if len(invites) != 1 || invites[0]["state"] != "reserved" {
		t.Fatalf("expected reserved invite, got %#v", invites)
	}
}

func TestRenewsOnlyATupleBoundCurrentCredentialAndReplaysItsCommittedResult(t *testing.T) {
	ctx := context.Background()
	now := int64(100)
	db := openDatabase(t)
	store := credentials.NewRelayCredentialStore(db, func() int64 { return now })
	_, basisConnID := inviteBasis(t, store, 1)
	resumeToken := "resume-token-1"
	if _, err := store.InstallCredential(ctx, credentials.InstallInput{
		RelayIdentity:           identity,
		RelayDeviceID:           relayDeviceID,
		ReqID:                   "install-1",
		NewResumeTokenHash:      credentials.HashCredential(resumeToken),
		OwningControlGeneration: 1,
		Authorization:           credentials.InstallAuthorization{Mode: credentials.AuthorizationModeRelayBasis, BasisConnID: basisConnID},
	}); err != nil {
		t.Fatalf("install credential: %v", err)
	}
	reservation, err := store.ReserveCredential(ctx, identity.RelayHostID, resumeToken)
	if err != nil {
		t.Fatalf("reserve resume: %v", err)
	}
	if reservation == nil {
		t.Fatal("resume did not reserve")
	}
	resolved, err := store.ResolveResume(ctx, identity.RelayHostID, resumeToken)
	if err != nil {
		t.Fatalf("resolve resume: %v", err)
	}
	if !reflect.DeepEqual(resolved, &credentials.DeviceIdentity{UserID: identity.UserID, RelayDeviceID: relayDeviceID}) {
		t.Fatalf("unexpected resolved identity: %#v", resolved)
	}
	if err := store.RecordConnectionBasis(ctx, credentials.ConnectionBasisInput{
		CredentialReservation:   *reservation,
		BasisConnID:             "resume-basis",
		OwningControlGeneration: 1,
		Deadline:                1_000,
	}); err != nil {
		t.Fatalf("record basis: %v", err)
	}
	now = 200
	confirmed, err := store.ConfirmResume(ctx, credentials.ConfirmResumeInput{
		RelayIdentity:           identity,
		ReqID:                   "confirm-1",
		BasisConnID:             "resume-basis",
		OwningControlGeneration: 1,
	})
	if err != nil {
		t.Fatalf("confirm resume: %v", err)
	}
	if !confirmed.Renewed || confirmed.AcceptedAs != "current" {
		t.Fatalf("unexpected confirmation: %#v", confirmed)
	}
	if err := store.DeactivateBasis(ctx, "resume-basis"); err != nil {
		t.Fatalf("deactivate basis: %v", err)
	}
	replayed, err := store.ConfirmResume(ctx, credentials.ConfirmResumeInput{
		RelayIdentity:           identity,
		ReqID:                   "confirm-1",
		BasisConnID:             "resume-basis",
		OwningControlGeneration: 1,
	})
	if err != nil {
		t.Fatalf("replay confirmation: %v", err)
	}
	if !reflect.DeepEqual(replayed, confirmed) {
		t.Fatalf("expected replayed result: replayed=%#v confirmed=%#v", replayed, confirmed)
	}
	_, err = store.ConfirmResume(ctx, credentials.ConfirmResumeInput{
		RelayIdentity:           identity,
		ReqID:                   "confirm-1",
		BasisConnID:             "other-basis",
		OwningControlGeneration: 1,
	})
	requireStoreError(t, err, "confirmation_tuple_mismatch")
}

func TestLeavesANowGraceVersionUnchangedAndRejectsLateExpiredAndRevokedTuples(t *testing.T) {
	ctx := context.Background()
	now := int64(100)
	db := openDatabase(t)
	store := credentials.NewRelayCredentialStore(db, func() int64 { return now })
	_, basisConnID := inviteBasis(t, store, 1)
	firstToken := "resume-token-1"
	first, err := store.InstallCredential(ctx, credentials.InstallInput{
		RelayIdentity:           identity,
		RelayDeviceID:           relayDeviceID,
		ReqID:                   "install-1",
		NewResumeTokenHash:      credentials.HashCredential(firstToken),
		OwningControlGeneration: 1,
		Authorization:           credentials.InstallAuthorization{Mode: credentials.AuthorizationModeRelayBasis, BasisConnID: basisConnID},
	})
	if err != nil {
		t.Fatalf("install first: %v", err)
	}
	firstReservation, err := store.ReserveCredential(ctx, identity.RelayHostID, firstToken)
	if err != nil {
		t.Fatalf("reserve first resume: %v", err)
	}
	if firstReservation == nil {
		t.Fatal("first resume did not reserve")
	}
	if err := store.RecordConnectionBasis(ctx, credentials.ConnectionBasisInput{
		CredentialReservation:   *firstReservation,
		BasisConnID:             "grace-basis",
		OwningControlGeneration: 1,
		Deadline:                100_000_000,
	}); err != nil {
		t.Fatalf("record grace basis: %v", err)
	}
	if err := store.RecordDirectAuthorization(ctx, credentials.DirectAuthorizationInput{
		RelayIdentity:           identity,
		RelayDeviceID:           relayDeviceID,
		DirectAuthID:            "rotate-direct",
		OwningControlGeneration: 1,
		Deadline:                1_000,
	}); err != nil {
		t.Fatalf("record direct authorization: %v", err)
	}
	now = 200
	expectedHash := credentials.HashCredential(firstToken)
	if _, err := store.InstallCredential(ctx, credentials.InstallInput{
		RelayIdentity:           identity,
		RelayDeviceID:           relayDeviceID,
		ReqID:                   "install-2",
		NewResumeTokenHash:      credentials.HashCredential("resume-token-2"),
		ExpectedCurrentHash:     &expectedHash,
		OwningControlGeneration: 1,
		Authorization:           credentials.InstallAuthorization{Mode: credentials.AuthorizationModeAuthenticatedDirect, DirectAuthID: "rotate-direct"},
	}); err != nil {
		t.Fatalf("install second: %v", err)
	}
	grace, err := store.ConfirmResume(ctx, credentials.ConfirmResumeInput{
		RelayIdentity:           identity,
		ReqID:                   "confirm-grace",
		BasisConnID:             "grace-basis",
		OwningControlGeneration: 1,
	})
	if err != nil {
		t.Fatalf("confirm grace: %v", err)
	}
	if grace.AcceptedAs != "current" || grace.Renewed || grace.CurrentVersion != 2 {
		t.Fatalf("unexpected grace confirmation: %#v", grace)
	}
	if grace.ResumeExpiresAt <= first.ResumeExpiresAt {
		t.Fatalf("expected later expiry: grace=%d first=%d", grace.ResumeExpiresAt, first.ResumeExpiresAt)
	}

	now += 24*60*60*1000 + 1
	_, err = store.ConfirmResume(ctx, credentials.ConfirmResumeInput{
		RelayIdentity:           identity,
		ReqID:                   "confirm-expired-grace",
		BasisConnID:             "grace-basis",
		OwningControlGeneration: 1,
	})
	requireStoreError(t, err, "reject-expired")

	currentReservation, err := store.ReserveCredential(ctx, identity.RelayHostID, "resume-token-2")
	if err != nil {
		t.Fatalf("reserve current resume: %v", err)
	}
	if currentReservation == nil {
		t.Fatal("current resume did not reserve")
	}
	if err := store.RecordConnectionBasis(ctx, credentials.ConnectionBasisInput{
		CredentialReservation:   *currentReservation,
		BasisConnID:             "revoked-basis",
		OwningControlGeneration: 1,
		Deadline:                now + 1_000,
	}); err != nil {
		t.Fatalf("record revoked basis: %v", err)
	}
	if err := store.Revoke(ctx, identity, relayDeviceID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	_, err = store.ConfirmResume(ctx, credentials.ConfirmResumeInput{
		RelayIdentity:           identity,
		ReqID:                   "confirm-revoked",
		BasisConnID:             "revoked-basis",
		OwningControlGeneration: 1,
	})
	requireStoreError(t, err, "reject-revoked")

	if err := store.RecordConnectionBasis(ctx, credentials.ConnectionBasisInput{
		CredentialReservation:   *currentReservation,
		BasisConnID:             "late-basis",
		OwningControlGeneration: 1,
		Deadline:                now - 1,
	}); err != nil {
		t.Fatalf("record late basis: %v", err)
	}
	_, err = store.ConfirmResume(ctx, credentials.ConfirmResumeInput{
		RelayIdentity:           identity,
		ReqID:                   "confirm-late",
		BasisConnID:             "late-basis",
		OwningControlGeneration: 1,
	})
	requireStoreError(t, err, "confirmation_not_active")
}

func TestConfirmResumeWithMissingBasisIsNotActive(t *testing.T) {
	ctx := context.Background()
	db := openDatabase(t)
	store := credentials.NewRelayCredentialStore(db, func() int64 { return 100 })
	_, err := store.ConfirmResume(ctx, credentials.ConfirmResumeInput{
		RelayIdentity:           identity,
		ReqID:                   "confirm-missing",
		BasisConnID:             "missing-basis",
		OwningControlGeneration: 1,
	})
	requireStoreError(t, err, "confirmation_not_active")
}
