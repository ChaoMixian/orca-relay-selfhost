package main

// ALERT_STATE binding substitutes.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// MemoryKVStore is an in-process KV binding (tests, local runs).
type MemoryKVStore struct {
	mu     sync.Mutex
	values map[string][]byte
}

// NewMemoryKVStore builds an empty store.
func NewMemoryKVStore() *MemoryKVStore {
	return &MemoryKVStore{values: map[string][]byte{}}
}

// Get implements KVStore.
func (store *MemoryKVStore) Get(key string) ([]byte, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	value, ok := store.values[key]
	return append([]byte(nil), value...), ok, nil
}

// Put implements KVStore.
func (store *MemoryKVStore) Put(key string, value []byte) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.values[key] = append([]byte(nil), value...)
	return nil
}

// FileKVStore keeps the state in one JSON file, so a restart keeps alerts.
type FileKVStore struct {
	Path string

	mu     sync.Mutex
	loaded bool
	values map[string]json.RawMessage
}

func (store *FileKVStore) loadLocked() error {
	if store.loaded {
		return nil
	}
	store.loaded = true
	store.values = map[string]json.RawMessage{}
	raw, err := os.ReadFile(store.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, &store.values)
}

// Get implements KVStore.
func (store *FileKVStore) Get(key string) ([]byte, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.loadLocked(); err != nil {
		return nil, false, err
	}
	value, ok := store.values[key]
	return append([]byte(nil), value...), ok, nil
}

// Put implements KVStore.
func (store *FileKVStore) Put(key string, value []byte) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.loadLocked(); err != nil {
		return err
	}
	store.values[key] = append(json.RawMessage(nil), value...)
	raw, err := json.Marshal(store.values)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(store.Path), 0o755); err != nil {
		return err
	}
	temporary := store.Path + ".tmp"
	if err := os.WriteFile(temporary, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, store.Path)
}
