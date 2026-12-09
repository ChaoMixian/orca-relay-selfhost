package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type fakeObjectStore struct {
	mu          sync.Mutex
	exists      bool
	generation  int
	body        []byte
	posts       int
	bumpOnPost  bool
	badMetadata bool
}

func (s *fakeObjectStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.URL.Path == "/metadata/token":
		_, _ = w.Write([]byte(`{"access_token":"tokentokentokentoken1234"}`))
		return
	case r.URL.Path == "/metadata/email":
		_, _ = w.Write([]byte("broker@project.iam.gserviceaccount.com\n"))
		return
	case strings.HasPrefix(r.URL.Path, "/upload/storage/v1/b/"):
		s.posts++
		if s.bumpOnPost {
			s.generation++
			s.bumpOnPost = false
		}
		expected := r.URL.Query().Get("ifGenerationMatch")
		current := "0"
		if s.exists {
			current = jsonNumber(s.generation)
		}
		if expected != current {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		body, _ := io.ReadAll(r.Body)
		s.body = body
		s.exists = true
		s.generation++
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"generation": jsonNumber(s.generation)})
		return
	case strings.Contains(r.URL.Path, "/storage/v1/b/"):
		if r.Method == http.MethodDelete {
			expected := r.URL.Query().Get("ifGenerationMatch")
			if !s.exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if expected != jsonNumber(s.generation) {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			s.exists = false
			s.body = nil
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if !s.exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if s.badMetadata {
			_ = json.NewEncoder(w).Encode(map[string]string{"generation": "0"})
			return
		}
		if r.URL.Query().Get("alt") == "media" {
			_, _ = w.Write(s.body)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"generation": jsonNumber(s.generation)})
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func jsonNumber(value int) string { return strconv.Itoa(value) }

func testLease(t *testing.T, store *fakeObjectStore, now *int64) *GoogleStorageMutationLease {
	t.Helper()
	server := httptest.NewServer(store)
	t.Cleanup(server.Close)
	return &GoogleStorageMutationLease{
		Bucket:      "bucket",
		ObjectName:  "lease object",
		ImageCommit: strings.Repeat("a", 40),
		StorageBase: server.URL,
		Metadata: &MetadataClient{
			Client: server.Client(),
			Root:   server.URL + "/metadata",
		},
		Now: func() int64 {
			if now == nil {
				return 1_700_000_000_000
			}
			return *now
		},
	}
}

func TestMutationLeaseLifecycle(t *testing.T) {
	store := &fakeObjectStore{}
	var now int64 = 1_700_000_000_000
	lease := testLease(t, store, &now)
	payload := []byte(`{"v":1,"operationId":"op-12345678"}`)
	digest := sha256.Sum256(payload)

	acquired, err := lease.Acquire("op-12345678", payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	if acquired.Generation != "1" || acquired.Record.RequestDigest != hex.EncodeToString(digest[:]) {
		t.Fatalf("acquired = %+v", acquired)
	}
	if acquired.Record.ExpiresAt-acquired.Record.AcquiredAt != 35*60*1000 {
		t.Fatalf("ttl = %d", acquired.Record.ExpiresAt-acquired.Record.AcquiredAt)
	}

	posts := store.posts
	if _, err := lease.Acquire("op-12345678", []byte(`{"v":1,"operationId":"other"}`), nil); !errors.Is(err, ErrMutationLeaseConflict) {
		t.Fatalf("second acquire = %v", err)
	}
	if store.posts != posts {
		t.Fatal("conflicting acquire reached storage")
	}

	expected := &ExpectedLease{
		Generation:    acquired.Generation,
		OperationID:   acquired.Record.OperationID,
		RequestDigest: acquired.Record.RequestDigest,
	}
	taken, err := lease.Acquire("op-12345678", []byte(`{"v":1,"operationId":"other"}`), expected)
	if err != nil {
		t.Fatal(err)
	}
	if taken.Generation != "2" {
		t.Fatalf("takeover generation = %s", taken.Generation)
	}

	if err := lease.Release(taken); err != nil {
		t.Fatal(err)
	}
	if store.exists {
		t.Fatal("release left the object")
	}
	if err := lease.Release(taken); err != nil {
		t.Fatalf("release missing object = %v", err)
	}
	if _, err := lease.Acquire("op-12345678", payload, &ExpectedLease{Generation: "9", OperationID: "op-12345678", RequestDigest: hex.EncodeToString(digest[:])}); !errors.Is(err, ErrMutationLeaseConflict) {
		t.Fatalf("expected lease with no object = %v", err)
	}
}

func TestMutationLeaseExpiryAndConcurrentChange(t *testing.T) {
	store := &fakeObjectStore{}
	var now int64 = 1_700_000_000_000
	lease := testLease(t, store, &now)
	payload := []byte(`{"v":1,"operationId":"op-12345678"}`)
	acquired, err := lease.Acquire("op-12345678", payload, nil)
	if err != nil {
		t.Fatal(err)
	}

	now = acquired.Record.ExpiresAt + 1
	if _, err := lease.Acquire("op-12345678", []byte(`{"v":1,"operationId":"other"}`), nil); err != nil {
		t.Fatalf("expired lease acquire = %v", err)
	}

	store.bumpOnPost = true
	if _, err := lease.Acquire("op-12345678", []byte(`{"v":1,"operationId":"third"}`), nil); !errors.Is(err, ErrMutationLeaseConflict) {
		t.Fatalf("concurrent change = %v", err)
	}
}

func TestMutationLeaseRejectsInvalidGeneration(t *testing.T) {
	store := &fakeObjectStore{exists: true, generation: 3, body: []byte(`{}`), badMetadata: true}
	lease := testLease(t, store, nil)
	if _, err := lease.Acquire("op-12345678", []byte(`{"v":1}`), nil); err == nil || err.Error() != "existing mutation lease has no valid generation" {
		t.Fatalf("error = %v", err)
	}
}
