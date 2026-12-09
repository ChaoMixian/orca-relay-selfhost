package connections

// Port of cloud/apps/relay/src/connections/host-close-reason-memory.ts.

import (
	"container/list"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// Retention matches the dormant assignment TTL: past it the host may have been
// rebalanced onto another cell, so this cell is no longer the one a phone asks.
var hostCloseReasonRetentionMs = relaycontract.ASSIGNMENT_LIMITS.DormantTTLMs

// A fleet-wide auth outage signs out every host at once; the cap bounds that
// burst well above any single cell's host count without becoming a leak.
const hostCloseReasonMaxEntries = 50_000

type hostCloseReasonEntry struct {
	key       string
	reason    relaycontract.RelayHostCloseReason
	expiresAt int64
}

// HostCloseReasonMemory remembers why a host control closed. Phones reach the
// cell named by assignment, which observed the close; restart loses only the
// explanation and falls back to the legacy generic verdict.
type HostCloseReasonMemory struct {
	now     func() int64
	entries map[string]*list.Element
	order   *list.List
}

// NewHostCloseReasonMemory builds the memory. A nil now means time.Now.
func NewHostCloseReasonMemory(now func() int64) *HostCloseReasonMemory {
	if now == nil {
		now = defaultNow
	}
	return &HostCloseReasonMemory{
		now:     now,
		entries: make(map[string]*list.Element),
		order:   list.New(),
	}
}

// Record stores a known reason. Unknown values, including every close from a
// host that predates the field and every abrupt 1006, are ignored.
func (m *HostCloseReasonMemory) Record(key string, reason any) {
	parsed := relaycontract.RelayHostCloseReasonFrom(reason)
	if parsed == nil {
		return
	}
	if element, ok := m.entries[key]; ok {
		m.order.Remove(element)
		delete(m.entries, key)
	}
	element := m.order.PushBack(&hostCloseReasonEntry{
		key:       key,
		reason:    *parsed,
		expiresAt: m.now() + hostCloseReasonRetentionMs,
	})
	m.entries[key] = element
	m.evict()
}

// Forget drops the remembered reason for a key.
func (m *HostCloseReasonMemory) Forget(key string) {
	if element, ok := m.entries[key]; ok {
		m.order.Remove(element)
		delete(m.entries, key)
	}
}

// Read returns the remembered reason, or nil.
func (m *HostCloseReasonMemory) Read(key string) *relaycontract.RelayHostCloseReason {
	element, ok := m.entries[key]
	if !ok {
		return nil
	}
	entry := element.Value.(*hostCloseReasonEntry)
	if entry.expiresAt <= m.now() {
		m.order.Remove(element)
		delete(m.entries, key)
		return nil
	}
	reason := entry.reason
	return &reason
}

// Size reports the number of remembered entries.
func (m *HostCloseReasonMemory) Size() int {
	return len(m.entries)
}

func (m *HostCloseReasonMemory) evict() {
	now := m.now()
	// Insertion order is recency order (Record removes before setting), so the
	// front is always the oldest survivor.
	for front := m.order.Front(); front != nil; front = m.order.Front() {
		entry := front.Value.(*hostCloseReasonEntry)
		if entry.expiresAt > now {
			break
		}
		m.order.Remove(front)
		delete(m.entries, entry.key)
	}
	for m.order.Len() > hostCloseReasonMaxEntries {
		front := m.order.Front()
		entry := front.Value.(*hostCloseReasonEntry)
		m.order.Remove(front)
		delete(m.entries, entry.key)
	}
}
