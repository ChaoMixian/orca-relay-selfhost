package processhost

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// NativeExecutableSelection is a candidate produced by NativeExecutableResolver.
// Candidates are not proof of a runnable program; native spawning decides that.
type NativeExecutableSelection struct {
	Program string
	File    string
	key     string
	entry   *nativeCacheEntry
}

type nativeCacheEntry struct {
	file      string
	native    bool
	stamp     string
	expiresAt time.Duration
}

// Probe results mirror the TS generator's sentinel values.
type probeResult struct {
	// native requests the original program without a native lookup.
	native bool
	found  bool
	stamp  string
}

var nativeLookupRequired = probeResult{native: true}

// NativeExecutableResolver caches darwin PATH lookups keyed by program and PATH.
type NativeExecutableResolver struct {
	platform string
	now      func() time.Duration
	start    time.Time

	mu      sync.Mutex
	entries map[string]*nativeCacheEntry
	pending map[string]*pendingNativeLookup
}

type pendingNativeLookup struct {
	done      chan struct{}
	selection NativeExecutableSelection
}

// NewNativeExecutableResolver builds a resolver for platform and a monotonic clock.
// A nil now uses time since construction.
func NewNativeExecutableResolver(platform string, now func() time.Duration) *NativeExecutableResolver {
	if now == nil {
		start := time.Now()
		now = func() time.Duration { return time.Since(start) }
	}
	return &NativeExecutableResolver{
		platform: platform,
		now:      now,
		entries:  make(map[string]*nativeCacheEntry),
		pending:  make(map[string]*pendingNativeLookup),
	}
}

var defaultNativeResolver = NewNativeExecutableResolver(currentPlatform(), nil)

// NativeExecutableResolverDefault is the process-wide resolver.
var NativeExecutableResolverDefault = defaultNativeResolver

func (r *NativeExecutableResolver) key(program string, env map[string]string) (string, bool) {
	path, hasPath := env["PATH"]
	if r.platform != "darwin" || program == "" || strings.Contains(program, "/") ||
		strings.ContainsRune(program, 0) || !hasPath || path == "" {
		return "", false
	}
	for _, entry := range strings.Split(path, ":") {
		if !filepath.IsAbs(entry) {
			return "", false
		}
	}
	encoded, _ := json.Marshal([2]string{program, path})
	return string(encoded), true
}

func (r *NativeExecutableResolver) store(key string, entry *nativeCacheEntry) {
	if _, exists := r.entries[key]; !exists && len(r.entries) >= 512 {
		for oldest := range r.entries {
			delete(r.entries, oldest)
			break
		}
	}
	r.entries[key] = entry
}

func (r *NativeExecutableResolver) probe(file string) probeResult {
	return probeNativeFile(file)
}

func (r *NativeExecutableResolver) lookup(program, path string, key string, hasKey bool) NativeExecutableSelection {
	native := NativeExecutableSelection{Program: program, File: program}
	if !hasKey {
		return native
	}
	previous := r.entries[key]
	if previous != nil && previous.expiresAt <= r.now() {
		delete(r.entries, key)
		previous = nil
	}
	if previous != nil && previous.native {
		return native
	}
	if previous != nil {
		validated := probeNativeFile(previous.file)
		if r.entries[key] != previous {
			return native
		}
		if !validated.native && validated.found && validated.stamp == previous.stamp {
			return NativeExecutableSelection{Program: program, File: previous.file, key: key, entry: previous}
		}
		delete(r.entries, key)
		previous = nil
	}
	for _, directory := range strings.Split(path, ":") {
		// Normalizing '..' would change discovery through symlinked PATH directories.
		file := directory + "/" + program
		found := r.probe(file)
		if found.native {
			return native
		}
		if found.found {
			// An overlapping lookup or failed launch may already have replaced this selection.
			if r.entries[key] != previous {
				return native
			}
			entry := &nativeCacheEntry{file: file, stamp: found.stamp, expiresAt: r.now() + 30*time.Second}
			r.store(key, entry)
			return NativeExecutableSelection{Program: program, File: file, key: key, entry: entry}
		}
	}
	if r.entries[key] == previous {
		delete(r.entries, key)
	}
	return native
}

// Resolve performs the lookup synchronously.
func (r *NativeExecutableResolver) Resolve(program string, env map[string]string) NativeExecutableSelection {
	if env == nil {
		env = processEnvMap()
	}
	key, hasKey := r.key(program, env)
	path := ""
	if hasKey {
		path = env["PATH"]
	}
	r.mu.Lock()
	selection := r.lookup(program, path, key, hasKey)
	r.mu.Unlock()
	return selection
}

// ResolveAsync performs the lookup and shares an in-flight lookup for the same key.
func (r *NativeExecutableResolver) ResolveAsync(program string, env map[string]string) (NativeExecutableSelection, error) {
	if env == nil {
		env = processEnvMap()
	}
	key, hasKey := r.key(program, env)
	if !hasKey {
		return r.Resolve(program, env), nil
	}
	r.mu.Lock()
	if pending, ok := r.pending[key]; ok {
		r.mu.Unlock()
		<-pending.done
		return pending.selection, nil
	}
	pending := &pendingNativeLookup{done: make(chan struct{})}
	if len(r.pending) >= 512 {
		for oldest := range r.pending {
			delete(r.pending, oldest)
			break
		}
	}
	r.pending[key] = pending
	r.mu.Unlock()

	path := env["PATH"]
	r.mu.Lock()
	selection := r.lookup(program, path, key, true)
	r.mu.Unlock()
	pending.selection = selection

	r.mu.Lock()
	if r.pending[key] == pending {
		delete(r.pending, key)
	}
	r.mu.Unlock()
	close(pending.done)
	return selection, nil
}

// File returns the executable to spawn, falling back to the program when a
// cached entry is stale or invalid.
func (r *NativeExecutableResolver) File(selection NativeExecutableSelection, env map[string]string) string {
	if env == nil {
		env = processEnvMap()
	}
	key, hasKey := selection.key, selection.key != ""
	entry := selection.entry
	if !hasKey || entry == nil {
		return selection.File
	}
	expectedKey, expectedHasKey := r.key(selection.Program, env)
	r.mu.Lock()
	current := r.entries[key]
	native := entry.native
	r.mu.Unlock()
	if !expectedHasKey || key != expectedKey || entry.expiresAt <= r.now() ||
		current != entry || native {
		return selection.Program
	}
	return selection.File
}

// NativeFallbackStarted records that the native candidate failed and the program
// itself was launched, so later selections skip the native path.
func (r *NativeExecutableResolver) NativeFallbackStarted(selection NativeExecutableSelection) {
	if selection.key == "" || selection.entry == nil {
		return
	}
	r.mu.Lock()
	if r.entries[selection.key] == selection.entry {
		selection.entry.native = true
	}
	r.mu.Unlock()
}

// Resolve uses the process-wide resolver.
func ResolveNativeExecutable(program string, env map[string]string) NativeExecutableSelection {
	return defaultNativeResolver.Resolve(program, env)
}

// ResolveNativeExecutableAsync uses the process-wide resolver.
func ResolveNativeExecutableAsync(program string, env map[string]string) (NativeExecutableSelection, error) {
	return defaultNativeResolver.ResolveAsync(program, env)
}
