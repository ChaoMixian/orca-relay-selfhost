package identity

// Port of googleMetadataIdentityToken/reusedIdentityToken from
// cloud/apps/relay/src/authentication/google-metadata-identity-token.ts.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	metadataIdentityEndpoint  = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
	metadataIdentityTimeoutMs = 5_000
)

// GoogleMetadataIdentityToken mints a Google identity token for an audience.
func GoogleMetadataIdentityToken(ctx context.Context, audience string, client *http.Client) (string, error) {
	if client == nil {
		client = &http.Client{Timeout: metadataIdentityTimeoutMs * time.Millisecond}
	}
	endpoint, err := url.Parse(metadataIdentityEndpoint)
	if err != nil {
		return "", err
	}
	query := endpoint.Query()
	query.Set("audience", audience)
	query.Set("format", "full")
	endpoint.RawQuery = query.Encode()
	requestCtx, cancel := context.WithTimeout(ctx, metadataIdentityTimeoutMs*time.Millisecond)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Metadata-Flavor", "Google")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", errors.New("metadata_identity_" + strconv.Itoa(response.StatusCode))
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(body))
	if len(token) == 0 || len(token) > 16*1024 {
		return "", errors.New("metadata_identity_invalid")
	}
	return token, nil
}

type reusedToken struct {
	value    string
	at       int64
	hasValue bool
}

type tokenFlight struct {
	done  chan struct{}
	value string
	err   error
}

// ReusedIdentityToken caches a successfully minted token for reuseMs; a failed
// mint is never reused.
func ReusedIdentityToken(mint func(context.Context) (string, error), now func() int64, reuseMs int64) func(context.Context) (string, error) {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	if reuseMs == 0 {
		reuseMs = 10 * 60_000
	}
	var mu sync.Mutex
	var cached reusedToken
	var flight *tokenFlight
	return func(ctx context.Context) (string, error) {
		at := now()
		mu.Lock()
		if flight != nil {
			pending := flight
			mu.Unlock()
			<-pending.done
			return pending.value, pending.err
		}
		if cached.hasValue && at-cached.at <= reuseMs {
			value := cached.value
			mu.Unlock()
			return value, nil
		}
		pending := &tokenFlight{done: make(chan struct{})}
		flight = pending
		mu.Unlock()
		value, err := mint(ctx)
		mu.Lock()
		if err == nil {
			cached = reusedToken{value: value, at: at, hasValue: true}
		}
		pending.value = value
		pending.err = err
		flight = nil
		close(pending.done)
		mu.Unlock()
		return value, err
	}
}
