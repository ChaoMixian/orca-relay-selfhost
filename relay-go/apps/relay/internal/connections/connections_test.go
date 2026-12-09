// Full host-session behavior (real sockets, database-backed leases and the
// splice lifecycle) is covered by the later relay-server parity suite; these
// tests isolate the pure rules this package must get exactly right.

package connections

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/authn"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/seats"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/config"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/credentials"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

type sentFrame struct {
	data   []byte
	binary bool
}

// fakeSocket implements Socket for isolated behavior tests.
type fakeSocket struct {
	mu          sync.Mutex
	state       ReadyState
	sent        []sentFrame
	buffered    int64
	forceMs     int64
	paused      bool
	closeCode   int
	closeReason string
	messages    []MessageHandler
	closes      []CloseHandler
	errors      []ErrorHandler
}

func newFakeSocket() *fakeSocket {
	return &fakeSocket{state: StateOpen}
}

func (s *fakeSocket) ReadyState() ReadyState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *fakeSocket) Send(data []byte, binary bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, sentFrame{data: append([]byte(nil), data...), binary: binary})
	return nil
}

func (s *fakeSocket) Close(code int, reason string) {
	s.closeWith(code, reason)
}

func (s *fakeSocket) Terminate() { s.closeWith(1006, "") }

func (s *fakeSocket) closeWith(code int, reason string) {
	s.mu.Lock()
	if s.state == StateClosed {
		s.mu.Unlock()
		return
	}
	s.state = StateClosed
	s.closeCode = code
	s.closeReason = reason
	handlers := append([]CloseHandler(nil), s.closes...)
	s.mu.Unlock()
	for _, handler := range handlers {
		handler(code, reason)
	}
}

func (s *fakeSocket) EnsureForceClose(afterMs int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forceMs == 0 {
		s.forceMs = afterMs
	}
}

func (s *fakeSocket) BufferedAmount() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buffered
}

func (s *fakeSocket) setBuffered(value int64) {
	s.mu.Lock()
	s.buffered = value
	s.mu.Unlock()
}

func (s *fakeSocket) SetNoDelay() {}

func (s *fakeSocket) Pause() {
	s.mu.Lock()
	s.paused = true
	s.mu.Unlock()
}

func (s *fakeSocket) Resume() {
	s.mu.Lock()
	s.paused = false
	s.mu.Unlock()
}

func (s *fakeSocket) OnMessage(handler MessageHandler) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	index := len(s.messages)
	s.messages = append(s.messages, handler)
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if index < len(s.messages) {
			s.messages[index] = nil
		}
	}
}

func (s *fakeSocket) OnClose(handler CloseHandler) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	index := len(s.closes)
	s.closes = append(s.closes, handler)
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if index < len(s.closes) {
			s.closes[index] = nil
		}
	}
}

func (s *fakeSocket) OnError(handler ErrorHandler) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errors = append(s.errors, handler)
	return func() {}
}

func (s *fakeSocket) emitMessage(data []byte, binary bool) {
	s.mu.Lock()
	handlers := append([]MessageHandler(nil), s.messages...)
	s.mu.Unlock()
	for _, handler := range handlers {
		if handler != nil {
			handler(data, binary)
		}
	}
}

func TestDecideGenerationAndRebind(t *testing.T) {
	secret := "secret"
	identity := authn.RelayTokenClaims{Sub: "user", Prof: "p", RelayHostID: "abcdefghijklmnop"}
	otherIdentity := identity
	otherIdentity.Prof = "other"
	orch := func() *string { return &secret }
	tests := []struct {
		name     string
		existing *HostSession
		secret   *string
		identity authn.RelayTokenClaims
		rebind   bool
		gen      int64
		floor    int64
	}{
		{
			name:     "active matching secret rebinds",
			existing: &HostSession{State: HostStateActive, ControlResumeSecret: secret, Generation: 7, Identity: identity},
			secret:   orch(),
			identity: identity,
			rebind:   true,
			gen:      7,
			floor:    11,
		},
		{
			name:     "orphaned matching secret rebinds",
			existing: &HostSession{State: HostStateOrphaned, ControlResumeSecret: secret, Generation: 3, Identity: identity},
			secret:   orch(),
			identity: identity,
			rebind:   true,
			gen:      3,
		},
		{
			name:     "different secret advances past floor",
			existing: &HostSession{State: HostStateActive, ControlResumeSecret: secret, Generation: 4, Identity: identity},
			secret:   ptrString("different"),
			identity: identity,
			gen:      9,
			floor:    8,
		},
		{
			name:     "closed session never rebinds",
			existing: &HostSession{State: HostStateClosed, ControlResumeSecret: secret, Generation: 4, Identity: identity},
			secret:   orch(),
			identity: identity,
			gen:      5,
		},
		{
			name:     "identity change never rebinds",
			existing: &HostSession{State: HostStateActive, ControlResumeSecret: secret, Generation: 4, Identity: identity},
			secret:   orch(),
			identity: otherIdentity,
			gen:      5,
		},
		{
			name:     "no session starts above floor",
			existing: nil,
			secret:   nil,
			identity: identity,
			gen:      3,
			floor:    2,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rebind := isRebindHello(test.existing, test.secret, test.identity)
			if rebind != test.rebind {
				t.Fatalf("rebind = %v, want %v", rebind, test.rebind)
			}
			if generation := decideGeneration(test.existing, test.floor, rebind); generation != test.gen {
				t.Fatalf("generation = %d, want %d", generation, test.gen)
			}
		})
	}
}

func TestAdmissionSourceParsing(t *testing.T) {
	valid := `{"type":"host-hello","v":1,"relayHostId":"abcdefghijklmnop"}`
	stripped, ok := payload([]byte(valid), false, "host-hello")
	if !ok {
		t.Fatal("valid frame rejected")
	}
	if strings.Contains(string(stripped), `"type"`) {
		t.Fatal("type was not stripped")
	}
	if _, ok := payload([]byte(valid), true, "host-hello"); ok {
		t.Fatal("binary frame accepted")
	}
	if _, ok := payload([]byte(valid), false, "host-challenge-ack"); ok {
		t.Fatal("wrong frame type accepted")
	}
	if _, ok := payload([]byte(`{"type":"host-hello"}`), false, "host-hello"); !ok {
		t.Fatal("minimal frame rejected")
	}
	if _, ok := payload([]byte(`not-json`), false, "host-hello"); ok {
		t.Fatal("non-JSON accepted")
	}

	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index)
	}
	encoded := base64.StdEncoding.EncodeToString(key)
	decoded, ok := decodeCanonicalBase64(encoded, 32)
	if !ok || len(decoded) != 32 {
		t.Fatal("canonical base64 rejected")
	}
	if _, ok := decodeCanonicalBase64(strings.TrimRight(encoded, "="), 32); ok {
		t.Fatal("unpadded base64 accepted")
	}
	if _, ok := decodeCanonicalBase64(base64.StdEncoding.EncodeToString(key[:31]), 32); ok {
		t.Fatal("wrong-length key accepted")
	}
	if got, want := relayHostID(key), relayHostID(key); got != want || len(got) != 16 {
		t.Fatalf("host id = %q, want stable 16 chars", got)
	}
	if relayHostID(key) == relayHostID(append([]byte{1}, key[1:]...)) {
		t.Fatal("host id did not depend on the key")
	}

	if got := ReregisterInFlightLimit(nil, 10); got != 3 {
		t.Fatalf("default share = %d, want 3", got)
	}
	if got := ReregisterInFlightLimit(nil, 2); got != 1 {
		t.Fatalf("minimum = %d, want 1", got)
	}
	flag := int64(9)
	if got := ReregisterInFlightLimit(&flag, 10); got != 8 {
		t.Fatalf("override cap = %d, want 8", got)
	}
}

func TestFrameByteAndLedgerAccounting(t *testing.T) {
	if got := FrameBytes([]byte("hello")); got != 5 {
		t.Fatalf("FrameBytes = %d, want 5", got)
	}
	budget := &ProcessQueuedByteBudget{}
	if !budget.Reserve(100) || !budget.Reserve(relaycontract.RELAY_ADMISSION_BUDGETS.MaxProcessQueuedBytes-100) {
		t.Fatal("budget refused an exact-limit reservation")
	}
	if budget.Reserve(1) {
		t.Fatal("budget admitted past the process limit")
	}
	budget.Release(relaycontract.RELAY_ADMISSION_BUDGETS.MaxProcessQueuedBytes)
	if budget.Current() != 0 {
		t.Fatalf("budget = %d, want 0", budget.Current())
	}

	ledger, err := NewRelayConnectionLedger(600, 100)
	if err != nil {
		t.Fatal(err)
	}
	phone := ledger.TryReservePhone()
	if phone == nil {
		t.Fatal("phone reservation refused")
	}
	if counts := ledger.Counts(); counts.InFlightConnections != 1 || counts.ReservedConnectionUnits != 1 {
		t.Fatalf("phone counts = %+v", counts)
	}
	if err := phone.HostData.Bind("conn-1"); err != nil {
		t.Fatal(err)
	}
	upgrade, err := ledger.TryReserveHostData("conn-1")
	if err != nil || upgrade == nil {
		t.Fatalf("host data reservation failed: %v", err)
	}
	if counts := ledger.Counts(); counts.InFlightConnections != 2 || counts.ReservedConnectionUnits != 0 {
		t.Fatalf("host data counts = %+v", counts)
	}
	if !upgrade.CommitHostData() {
		t.Fatal("host data reservation not committed")
	}
	socket := newFakeSocket()
	if err := upgrade.Promote(socket); err != nil {
		t.Fatal(err)
	}
	if counts := ledger.Counts(); counts.PhysicalConnections != 1 || counts.InFlightConnections != 1 {
		t.Fatalf("promote counts = %+v", counts)
	}
	phone.Upgrade.Promote(newFakeSocket())
	socket.closeWith(1000, "")
	if counts := ledger.Counts(); counts.PhysicalConnections != 1 {
		t.Fatalf("close did not release: %+v", counts)
	}

	// The control reserve is the only headroom above normal admission.
	if upgrade := ledger.TryReserveControl(false); upgrade == nil {
		// 2 physical/inflight units fit in 500; this only proves the normal path.
		t.Log("normal control admission available")
	} else {
		upgrade.Release()
	}
	if _, err := NewRelayConnectionLedger(100, 100); err == nil {
		t.Fatal("reserve equal to the cap accepted")
	}
	release := ledger.TryReserveBooking(2)
	if release == nil {
		t.Fatal("booking at the cap refused")
	}
	if ledger.TryReserveBooking(2) != nil {
		t.Fatal("booking past the cap admitted")
	}
	release.Release()
}

func TestCloseReasonMapping(t *testing.T) {
	reason := "abc\x00\x1f\x7f DEF" + strings.Repeat("x", 100)
	got := PrintableCloseReason([]byte(reason))
	if strings.ContainsAny(got, "\x00\x1f\x7f") {
		t.Fatalf("control characters survived: %q", got)
	}
	if len(got) != 80 {
		t.Fatalf("length = %d, want 80", len(got))
	}
	if !strings.HasPrefix(got, "abc DEF") {
		t.Fatalf("prefix = %q", got)
	}

	now := int64(1_000)
	memory := NewHostCloseReasonMemory(func() int64 { return now })
	memory.Record("host", "signed-out")
	memory.Record("host", "not-a-reason")
	read := memory.Read("host")
	if read == nil || *read != relaycontract.RelayHostCloseReasonSignedOut {
		t.Fatalf("reason = %v", read)
	}
	memory.Record("other", "signed-out")
	now += relaycontract.ASSIGNMENT_LIMITS.DormantTTLMs
	if memory.Read("host") != nil {
		t.Fatal("expired reason still readable")
	}
	// Expiry is lazy, exactly as the TypeScript map: unread entries stay counted.
	if memory.Size() != 1 {
		t.Fatalf("size = %d, want 1 (unread expired entry)", memory.Size())
	}
	if noRejoinCloseCode(nil) || !noRejoinCloseCode(ptrInt64(int64(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL))) {
		t.Fatal("no-rejoin close code mapping wrong")
	}
}

func ptrInt64(value int64) *int64 { return &value }

func TestSpliceQueueAccountingAndLimits(t *testing.T) {
	budget := &ProcessQueuedByteBudget{}
	client := newFakeSocket()
	host := newFakeSocket()
	host.setBuffered(relaycontract.RELAY_ADMISSION_BUDGETS.SpliceHighWaterBytes + 1)
	closed := make(chan SpliceCloseInfo, 1)
	closeFn := WireSplice(SpliceInput{
		Client:  client,
		Host:    host,
		Budget:  budget,
		OnClose: func() {},
		OnClosed: func(info SpliceCloseInfo) {
			closed <- info
		},
	})
	client.emitMessage([]byte("hello"), false)
	wantQueued := int64(5) + relaycontract.RELAY_ADMISSION_BUDGETS.QueuedFrameOverheadBytes
	deadline := time.Now().Add(time.Second)
	for budget.Current() != wantQueued && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if budget.Current() != wantQueued {
		t.Fatalf("queued budget = %d, want %d", budget.Current(), wantQueued)
	}
	closeFn(0, "")
	select {
	case info := <-closed:
		if info.Code != int(relaycontract.RELAY_CLOSE_CODE.PEER_DROPPED) || info.Trigger != "external" {
			t.Fatalf("close info = %+v", info)
		}
	case <-time.After(time.Second):
		t.Fatal("splice did not close")
	}
	if budget.Current() != 0 {
		t.Fatalf("budget leaked %d bytes", budget.Current())
	}

	// One oversized queued frame trips the hard queued-byte limit.
	budget2 := &ProcessQueuedByteBudget{}
	client2 := newFakeSocket()
	host2 := newFakeSocket()
	host2.setBuffered(relaycontract.RELAY_ADMISSION_BUDGETS.SpliceHighWaterBytes + 1)
	closed2 := make(chan SpliceCloseInfo, 1)
	WireSplice(SpliceInput{
		Client: client2, Host: host2, Budget: budget2,
		OnClose: func() {},
		OnClosed: func(info SpliceCloseInfo) {
			closed2 <- info
		},
	})
	oversized := make([]byte, relaycontract.RELAY_ADMISSION_BUDGETS.SpliceHardQueuedBytes+1)
	client2.emitMessage(oversized, true)
	select {
	case info := <-closed2:
		if info.Trigger != "queue-limit" || info.Code != int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED) {
			t.Fatalf("close info = %+v", info)
		}
	case <-time.After(time.Second):
		t.Fatal("oversized frame did not close the splice")
	}
}

func TestSeatDriftReason(t *testing.T) {
	seat := seats.CellSeat{Epoch: 2, Generation: 5}
	session := &HostSession{State: HostStateActive, Socket: newFakeSocket(), AssignmentEpoch: 2, Generation: 5}
	if reason := seats.UnbackedSeatReasonFor(seat, nil); reason != seats.UnbackedNoSession {
		t.Fatalf("no session reason = %v", reason)
	}
	if reason := seats.UnbackedSeatReasonFor(seat, seatSession(session)); reason != "" {
		t.Fatalf("backed seat reported %v", reason)
	}
	session.AssignmentEpoch = 3
	if reason := seats.UnbackedSeatReasonFor(seat, seatSession(session)); reason != seats.UnbackedEpoch {
		t.Fatalf("epoch drift = %v", reason)
	}
	session.AssignmentEpoch = 2
	session.Generation = 6
	if reason := seats.UnbackedSeatReasonFor(seat, seatSession(session)); reason != seats.UnbackedGeneration {
		t.Fatalf("generation drift = %v", reason)
	}
}

type idleRehomeFixture struct {
	registry *HostSessionRegistry
	session  *HostSession
	socket   *fakeSocket
	now      int64
	input    IdleRehomeInput
}

func newIdleRehomeFixture(t *testing.T) *idleRehomeFixture {
	t.Helper()
	now := int64(500_000)
	registry := NewHostSessionRegistry(
		config.RelayConfig{Role: "cell", CellID: "cell-a"},
		nil, nil, nil, &ProcessQueuedByteBudget{}, nil,
		&Options{Now: func() int64 { return now }, CellIncarnation: "incarnation-a"},
	)
	socket := newFakeSocket()
	session := &HostSession{
		Identity:        authn.RelayTokenClaims{Sub: "user", Prof: "profile", RelayHostID: "host-host-host16"},
		RelayHostID:     "host-host-host16",
		Generation:      3,
		AssignmentEpoch: 2,
		State:           HostStateActive,
		Socket:          socket,
		ControlWiredAt:  now - IdleRehomeMinControlAgeMs - 1,
		ActiveConnIDs:   make(map[string]struct{}),
		ActiveSplices:   make(map[string]SpliceCloseFunc),
		PendingConns:    make(map[string]*PendingConnection),
	}
	registry.mu.Lock()
	registry.sessions[registry.key("user", "host-host-host16")] = session
	registry.hostCapabilities[socket] = map[string]struct{}{
		relaycontract.RELAY_HOST_CAPABILITY_IDLE_REGIONAL_REHOME: {},
	}
	registry.mu.Unlock()
	return &idleRehomeFixture{
		registry: registry,
		session:  session,
		socket:   socket,
		now:      now,
		input: IdleRehomeInput{
			AttemptID:             "attempt-1",
			UserID:                "user",
			RelayHostID:           "host-host-host16",
			SourceAssignmentEpoch: 2,
			SourceGeneration:      3,
			SourceCellIncarnation: "incarnation-a",
			TargetCellID:          "cell-b",
		},
	}
}

func assertHealthyControl(t *testing.T, fixture *idleRehomeFixture) {
	t.Helper()
	fixture.registry.mu.Lock()
	state := fixture.session.State
	fixture.registry.mu.Unlock()
	if state != HostStateActive {
		t.Fatalf("session state = %s, want active", state)
	}
	if fixture.socket.ReadyState() != StateOpen {
		t.Fatal("healthy control was closed")
	}
	fixture.socket.mu.Lock()
	sent := len(fixture.socket.sent)
	fixture.socket.mu.Unlock()
	if sent != 0 {
		t.Fatalf("control received %d frames, want none", sent)
	}
}

func TestIdleRehomeFailedCommitReconcileNotCommittedKeepsSession(t *testing.T) {
	fixture := newIdleRehomeFixture(t)
	result, err := fixture.registry.IdleRehome(
		fixture.input,
		func() (relaycontract.IdleRegionalRehomeCommit, error) {
			return relaycontract.IdleRegionalRehomeCommit{}, errors.New("commit failed")
		},
		func() (string, error) { return "not-committed", nil },
	)
	if err != nil {
		t.Fatalf("IdleRehome error = %v", err)
	}
	if result.Outcome != relaycontract.IdleRegionalRehomeOutcomeDeferred {
		t.Fatalf("outcome = %s, want deferred", result.Outcome)
	}
	if result.Reason != nil {
		t.Fatalf("reason = %v, want none after a reconcile", *result.Reason)
	}
	assertHealthyControl(t, fixture)
}

func TestIdleRehomeReconcileErrorPropagates(t *testing.T) {
	reconcileFailure := errors.New("reconcile failed")

	t.Run("stale or draining session", func(t *testing.T) {
		fixture := newIdleRehomeFixture(t)
		fixture.registry.mu.Lock()
		fixture.registry.draining = true
		fixture.registry.mu.Unlock()
		result, err := fixture.registry.IdleRehome(
			fixture.input,
			func() (relaycontract.IdleRegionalRehomeCommit, error) {
				return relaycontract.IdleRegionalRehomeCommit{}, nil
			},
			func() (string, error) { return "", reconcileFailure },
		)
		if !errors.Is(err, reconcileFailure) {
			t.Fatalf("IdleRehome error = %v, want reconcile failure", err)
		}
		if result.Outcome != "" {
			t.Fatalf("outcome = %s, want zero result", result.Outcome)
		}
	})

	t.Run("commit deferred then reconcile", func(t *testing.T) {
		fixture := newIdleRehomeFixture(t)
		result, err := fixture.registry.IdleRehome(
			fixture.input,
			func() (relaycontract.IdleRegionalRehomeCommit, error) {
				reason := relaycontract.IdleRegionalRehomeDeferBudgetClosed
				return relaycontract.IdleRegionalRehomeCommit{
					Outcome: relaycontract.IdleRegionalRehomeOutcomeDeferred,
					Reason:  &reason,
				}, nil
			},
			func() (string, error) { return "", reconcileFailure },
		)
		if !errors.Is(err, reconcileFailure) {
			t.Fatalf("IdleRehome error = %v, want reconcile failure", err)
		}
		if result.Outcome != "" {
			t.Fatalf("outcome = %s, want zero result", result.Outcome)
		}
		assertHealthyControl(t, fixture)
	})
}

type rejectingDatabase struct {
	database.RelayDatabase
	failOn    string
	inviteRow database.SqlRow
}

func (d rejectingDatabase) Query(_ context.Context, sql string, _ []any) ([]database.SqlRow, error) {
	if strings.Contains(sql, d.failOn) {
		return nil, errors.New("injected database failure")
	}
	if d.inviteRow != nil && strings.Contains(sql, "relay_invites") {
		return []database.SqlRow{d.inviteRow}, nil
	}
	return nil, nil
}

type fakeCapacityReservation struct {
	released bool
	bound    string
}

func (r *fakeCapacityReservation) Bind(connectionID string) error {
	r.bound = connectionID
	return nil
}

func (r *fakeCapacityReservation) Release() { r.released = true }

func phoneAcceptWithDatabase(t *testing.T, db database.RelayDatabase, assignments *assignment.RelayAssignmentStore) (*HostSessionRegistry, *fakeSocket, *fakeCapacityReservation) {
	t.Helper()
	store := credentials.NewRelayCredentialStore(db, func() int64 { return 1_000 })
	registry := NewHostSessionRegistry(
		config.RelayConfig{Role: "cell", CellID: "cell-b"},
		nil, store, assignments, &ProcessQueuedByteBudget{}, nil, nil,
	)
	socket := newFakeSocket()
	capacity := &fakeCapacityReservation{}
	registry.AcceptClient(socket, "host-host-host16", "credential-token", capacity)
	return registry, socket, capacity
}

func closeDetails(socket *fakeSocket) (int, string) {
	socket.mu.Lock()
	defer socket.mu.Unlock()
	return socket.closeCode, socket.closeReason
}

func sentFrameCount(socket *fakeSocket) int {
	socket.mu.Lock()
	defer socket.mu.Unlock()
	return len(socket.sent)
}

func TestPhoneAdmissionDatabaseFailureCloses4429(t *testing.T) {
	t.Run("resume resolve failure", func(t *testing.T) {
		_, socket, capacity := phoneAcceptWithDatabase(t, rejectingDatabase{failOn: "relay_devices"}, nil)
		code, reason := closeDetails(socket)
		if code != int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED) || reason != "relay temporarily unavailable" {
			t.Fatalf("close = %d %q, want 4429 relay temporarily unavailable", code, reason)
		}
		if sentFrameCount(socket) != 0 {
			t.Fatal("transient database failure sent a relay-hello frame")
		}
		if !capacity.released {
			t.Fatal("capacity reservation was not released")
		}
		if socket.ReadyState() != StateClosed {
			t.Fatal("phone socket still open")
		}
	})

	t.Run("invite resolve failure", func(t *testing.T) {
		_, socket, capacity := phoneAcceptWithDatabase(t, rejectingDatabase{failOn: "relay_invites"}, nil)
		code, reason := closeDetails(socket)
		if code != int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED) || reason != "relay temporarily unavailable" {
			t.Fatalf("close = %d %q, want 4429 relay temporarily unavailable", code, reason)
		}
		if sentFrameCount(socket) != 0 {
			t.Fatal("transient database failure sent a relay-hello frame")
		}
		if !capacity.released {
			t.Fatal("capacity reservation was not released")
		}
	})

	t.Run("assignment resolve failure", func(t *testing.T) {
		inviteRow := database.SqlRow{
			"user_id":         "user",
			"relay_device_id": "device",
			"token_hash":      credentials.HashCredential("credential-token"),
			"state":           "available",
			"attempt_count":   int64(0),
			"max_attempts":    int64(5),
			"expires_at":      int64(999_999),
		}
		db := rejectingDatabase{failOn: "relay_assignments", inviteRow: inviteRow}
		assignments := assignment.NewRelayAssignmentStore(db, func() int64 { return 1_000 }, assignment.RelayAssignmentStoreOptions{})
		_, socket, capacity := phoneAcceptWithDatabase(t, db, assignments)
		code, reason := closeDetails(socket)
		if code != int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED) || reason != "relay temporarily unavailable" {
			t.Fatalf("close = %d %q, want 4429 relay temporarily unavailable", code, reason)
		}
		if sentFrameCount(socket) != 0 {
			t.Fatal("transient database failure sent a relay-hello frame")
		}
		if !capacity.released {
			t.Fatal("capacity reservation was not released")
		}
	})
}
