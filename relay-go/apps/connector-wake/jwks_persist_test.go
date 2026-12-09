package main

// Port of cloud/apps/connector-wake/test/jwks-persist.test.ts: a malformed 200
// from auth must not replace the process's last good key set.

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestPersistedJWKSKeepsLastGoodSet(t *testing.T) {
	cache := NewJWKSCache()
	key := newES256Key(t)
	good, _ := json.Marshal(map[string]any{"keys": []map[string]string{jwkFor(key, "k")}})
	bodies := [][]byte{good, []byte(`{"keys":[null]}`)}
	url := "https://auth.test.invalid/jwks"
	fetch := func(*http.Request) (*http.Response, error) {
		body := bodies[0]
		bodies = bodies[1:]
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytesReader(body))}, nil
	}
	now := time.Now()
	persisting := PersistingFetch(cache, url, fetch, func() time.Time { return now })
	for range 2 {
		response, err := persisting(&http.Request{})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(response.Body)
		response.Body.Close()
	}
	set, ok := cache.ReadPersistedJWKS(url, now)
	if !ok || len(set.Keys) != 1 || set.Keys[0].Kid != "k" {
		t.Fatalf("persisted = %+v, %v", set, ok)
	}
	if _, ok := cache.ReadPersistedJWKS(url, now.Add(PERSISTED_JWKS_MAX_STALE_MS*time.Millisecond+time.Millisecond)); ok {
		t.Fatal("stale set returned")
	}
}

func bytesReader(raw []byte) io.Reader {
	return &sliceReader{raw: raw}
}

type sliceReader struct{ raw []byte }

func (reader *sliceReader) Read(buffer []byte) (int, error) {
	if len(reader.raw) == 0 {
		return 0, io.EOF
	}
	n := copy(buffer, reader.raw)
	reader.raw = reader.raw[n:]
	return n, nil
}
