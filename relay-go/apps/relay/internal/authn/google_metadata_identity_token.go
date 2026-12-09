package authn

// Port of cloud/apps/relay/src/authentication/google-metadata-identity-token.ts.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	metadataIdentityEndpoint = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
	metadataIdentityTimeout  = 5 * time.Second
	metadataIdentityMaxBytes = 16 * 1024
)

// GoogleMetadataIdentityToken mints a Google identity token for audience from
// the metadata server. Optional fetch replaces http.DefaultClient.Do.
func GoogleMetadataIdentityToken(
	ctx context.Context,
	audience string,
	fetch ...JwksFetchFunc,
) (string, error) {
	endpoint, err := url.Parse(metadataIdentityEndpoint)
	if err != nil {
		return "", err
	}
	endpoint.RawQuery = "audience=" + url.QueryEscape(audience) + "&format=full"
	requestContext, cancel := context.WithTimeout(ctx, metadataIdentityTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Metadata-Flavor", "Google")
	do := func(ctx context.Context, request *http.Request) (*http.Response, error) {
		return http.DefaultClient.Do(request)
	}
	if len(fetch) > 0 && fetch[0] != nil {
		do = fetch[0]
	}
	response, err := do(requestContext, request)
	if err != nil {
		return "", err
	}
	if response == nil {
		return "", fmt.Errorf("metadata_identity_%d", http.StatusInternalServerError)
	}
	if response.Body != nil {
		defer response.Body.Close()
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("metadata_identity_%d", response.StatusCode)
	}
	if response.Body == nil {
		return "", fmt.Errorf("metadata_identity_invalid")
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(body))
	if token == "" || utf16Length(token) > metadataIdentityMaxBytes {
		return "", fmt.Errorf("metadata_identity_invalid")
	}
	return token, nil
}

type identityTokenEntry struct {
	done  chan struct{}
	at    time.Time
	value string
	err   error
}

// ReusedIdentityToken caches a successful mint for reuseMs; a failed mint is
// never reused. Google identity tokens live an hour, so minting one per request
// would be a metadata read each.
func ReusedIdentityToken(
	mint func() (string, error),
	now func() time.Time,
	reuseMs time.Duration,
) func() (string, error) {
	if now == nil {
		now = time.Now
	}
	var mu sync.Mutex
	var token *identityTokenEntry
	return func() (string, error) {
		at := now()
		mu.Lock()
		if token == nil || at.Sub(token.at) > reuseMs {
			entry := &identityTokenEntry{done: make(chan struct{}), at: at}
			token = entry
			mu.Unlock()
			value, err := mint()
			mu.Lock()
			entry.value = value
			entry.err = err
			if err != nil && token == entry {
				token = nil
			}
			close(entry.done)
			mu.Unlock()
			return value, err
		}
		entry := token
		mu.Unlock()
		<-entry.done
		return entry.value, entry.err
	}
}

func utf16Length(value string) int {
	length := 0
	for _, character := range value {
		if character > 0xffff {
			length += 2
		} else {
			length++
		}
	}
	return length
}
