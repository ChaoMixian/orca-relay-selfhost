package credentials

// Port of cloud/apps/relay/src/credentials/memory-resume-confirmations.ts.

import (
	"container/list"
	"context"
	"sync"
	"time"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// Step 6: what a memory cell keeps instead of relay_connection_bases and
// relay_confirm_results. Both live and die with this process; a restart takes
// the splices with it.

// MemoryConnectionBasis is an in-process connection basis.
type MemoryConnectionBasis struct {
	RelayIdentity
	BasisConnID               string
	RelayDeviceID             string
	AcceptedCredentialVersion int64
	AcceptedAs                string
	OwningControlGeneration   int64
	Deadline                  int64
}

// ResumeConfirmRequest identifies a confirmation request.
type ResumeConfirmRequest struct {
	RelayIdentity
	ReqID                   string
	BasisConnID             string
	OwningControlGeneration int64
}

// MemoryConfirmResultRetentionMs keeps a retried confirm answer for ten minutes.
const MemoryConfirmResultRetentionMs = 10 * 60 * 1000

type storedMemoryResult struct {
	key         string
	basisConnID string
	result      relaycontract.DeviceResumeConfirmed
	at          int64
}

func memoryResultKey(request ResumeConfirmRequest) string {
	return request.UserID + "\x00" + request.RelayHostID + "\x00" + request.ReqID
}

// MemoryResumeConfirmations keeps memory-cell confirmations.
type MemoryResumeConfirmations struct {
	store            *RelayCredentialStore
	now              func() int64
	onRenewalFailure func(error)

	mu      sync.Mutex
	bases   map[string]MemoryConnectionBasis
	results map[string]*list.Element
	// Insertion order is age order, so expiry walks from the front.
	order *list.List
}

// NewMemoryResumeConfirmations builds the in-process confirmation cache.
func NewMemoryResumeConfirmations(store *RelayCredentialStore, now func() int64, onRenewalFailure func(error)) *MemoryResumeConfirmations {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &MemoryResumeConfirmations{
		store:            store,
		now:              now,
		onRenewalFailure: onRenewalFailure,
		bases:            make(map[string]MemoryConnectionBasis),
		results:          make(map[string]*list.Element),
		order:            list.New(),
	}
}

// Open records a memory basis.
func (m *MemoryResumeConfirmations) Open(basis MemoryConnectionBasis) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bases[basis.BasisConnID] = basis
}

// Close forgets a memory basis.
func (m *MemoryResumeConfirmations) Close(basisConnID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.bases, basisConnID)
}

// Owns routes by basis ownership, not current switch, so a mid-confirm flip
// cannot send an in-memory basis to nonexistent DB state.
func (m *MemoryResumeConfirmations) Owns(request ResumeConfirmRequest) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireResultsLocked()
	if _, ok := m.bases[request.BasisConnID]; ok {
		return true
	}
	_, ok := m.results[memoryResultKey(request)]
	return ok
}

// Confirm answers a memory-basis resume confirmation.
func (m *MemoryResumeConfirmations) Confirm(ctx context.Context, request ResumeConfirmRequest) (relaycontract.DeviceResumeConfirmed, error) {
	m.mu.Lock()
	m.expireResultsLocked()
	key := memoryResultKey(request)
	if element, ok := m.results[key]; ok {
		prior := element.Value.(*storedMemoryResult)
		if prior.basisConnID != request.BasisConnID {
			m.mu.Unlock()
			return relaycontract.DeviceResumeConfirmed{}, storeError("confirmation_tuple_mismatch")
		}
		result := prior.result
		m.mu.Unlock()
		return result, nil
	}
	basis, ok := m.bases[request.BasisConnID]
	if !ok ||
		basis.UserID != request.UserID ||
		basis.RelayHostID != request.RelayHostID ||
		basis.OwningControlGeneration != request.OwningControlGeneration ||
		basis.Deadline < m.now() {
		m.mu.Unlock()
		return relaycontract.DeviceResumeConfirmed{}, storeError("confirmation_not_active")
	}
	m.mu.Unlock()

	result, err := m.store.ConfirmMemoryResume(ctx, MemoryResumeConfirmInput{
		RelayIdentity:             basis.RelayIdentity,
		ReqID:                     request.ReqID,
		BasisConnID:               basis.BasisConnID,
		RelayDeviceID:             basis.RelayDeviceID,
		AcceptedCredentialVersion: basis.AcceptedCredentialVersion,
		AcceptedAs:                basis.AcceptedAs,
	}, MemoryResumeConfirmOptions{OnRenewalFailure: m.onRenewalFailure})
	if err != nil {
		return relaycontract.DeviceResumeConfirmed{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	// A concurrent confirm of the same request may have stored its answer while
	// this one ran; the first stored answer wins, as the durable table does.
	if element, ok := m.results[key]; ok {
		prior := element.Value.(*storedMemoryResult)
		if prior.basisConnID != request.BasisConnID {
			return relaycontract.DeviceResumeConfirmed{}, storeError("confirmation_tuple_mismatch")
		}
		return prior.result, nil
	}
	m.results[key] = m.order.PushBack(&storedMemoryResult{
		key:         key,
		basisConnID: basis.BasisConnID,
		result:      result,
		at:          m.now(),
	})
	return result, nil
}

func (m *MemoryResumeConfirmations) expireResultsLocked() {
	cutoff := m.now() - MemoryConfirmResultRetentionMs
	for element := m.order.Front(); element != nil; {
		stored := element.Value.(*storedMemoryResult)
		if stored.at > cutoff {
			break
		}
		next := element.Next()
		m.order.Remove(element)
		delete(m.results, stored.key)
		element = next
	}
}
