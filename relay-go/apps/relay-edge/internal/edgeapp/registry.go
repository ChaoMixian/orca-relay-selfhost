package edgeapp

// In-process replacement for the Worker's Durable Object namespaces: one
// serialized actor per object name, created on demand.

import (
	"sync"
)

// Registry owns every object in this process.
type Registry struct {
	env     *Env
	mu      sync.Mutex
	hosts   map[string]*HostRelay
	splices map[string]*SpliceRelay
	users   map[string]*UserHosts
}

// NewRegistry builds the namespace registry and attaches it to env.
func NewRegistry(env *Env) *Registry {
	registry := &Registry{
		env:     env,
		hosts:   map[string]*HostRelay{},
		splices: map[string]*SpliceRelay{},
		users:   map[string]*UserHosts{},
	}
	env.Objects = registry
	return registry
}

// Host returns (creating if needed) the HostRelay for a relayHostId.
func (r *Registry) Host(name string) *HostRelay {
	r.mu.Lock()
	defer r.mu.Unlock()
	if actor, ok := r.hosts[name]; ok {
		return actor
	}
	actor := newHostRelay(r, name)
	r.hosts[name] = actor
	return actor
}

// Splice returns the SpliceRelay for an object name (<relayHostId>.<slot>).
func (r *Registry) Splice(name string) *SpliceRelay {
	r.mu.Lock()
	defer r.mu.Unlock()
	if actor, ok := r.splices[name]; ok {
		return actor
	}
	actor := newSpliceRelay(r, name)
	r.splices[name] = actor
	return actor
}

// UserHosts returns the erasure index object for a user.
func (r *Registry) UserHosts(name string) *UserHosts {
	r.mu.Lock()
	defer r.mu.Unlock()
	if actor, ok := r.users[name]; ok {
		return actor
	}
	actor := newUserHosts(r, name)
	r.users[name] = actor
	return actor
}

// DiscardHostIfEmpty forgets an object that a request created but that holds
// no sockets and no storage. /v1/connect uses it for an unauthenticated id
// that turned out not to be a pushed host, so random ids do not accumulate.
func (r *Registry) DiscardHostIfEmpty(name string) {
	r.mu.Lock()
	actor, ok := r.hosts[name]
	r.mu.Unlock()
	if !ok || actor == nil || !actor.emptyForEviction() {
		return
	}
	r.mu.Lock()
	if r.hosts[name] != actor {
		r.mu.Unlock()
		return
	}
	delete(r.hosts, name)
	r.mu.Unlock()
	actor.close()
}

// Close releases every object's SQLite handle.
func (r *Registry) Close() {
	r.mu.Lock()
	hosts := make([]*HostRelay, 0, len(r.hosts))
	for _, actor := range r.hosts {
		hosts = append(hosts, actor)
	}
	users := make([]*UserHosts, 0, len(r.users))
	for _, actor := range r.users {
		users = append(users, actor)
	}
	r.mu.Unlock()
	for _, actor := range hosts {
		actor.close()
	}
	for _, actor := range users {
		actor.close()
	}
}
