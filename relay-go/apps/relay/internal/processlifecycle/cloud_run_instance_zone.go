package processlifecycle

// Port of cloud/apps/relay/src/process-lifecycle/cloud-run-instance-zone.ts.

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	instanceZoneURL     = "http://metadata.google.internal/computeMetadata/v1/instance/zone"
	instanceZoneTimeout = 3 * time.Second
)

var instanceZonePattern = regexp.MustCompile(`^[a-z0-9-]+$`)

// ReadCloudRunInstanceZone reads the zone label once at boot. Metadata lookup
// failure must not fail boot, so it reports absence instead of an error.
func ReadCloudRunInstanceZone(ctx context.Context, fetch ...FetchFunc) (string, bool) {
	fetchImpl := func(ctx context.Context, request *http.Request) (*http.Response, error) {
		return http.DefaultClient.Do(request)
	}
	if len(fetch) > 0 && fetch[0] != nil {
		fetchImpl = fetch[0]
	}
	requestContext, cancel := context.WithTimeout(ctx, instanceZoneTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, instanceZoneURL, nil)
	if err != nil {
		return "", false
	}
	request.Header.Set("Metadata-Flavor", "Google")
	response, err := fetchImpl(requestContext, request)
	if err != nil || response == nil {
		return "", false
	}
	if response.Body != nil {
		defer response.Body.Close()
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", false
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", false
	}
	trimmed := strings.TrimSpace(string(body))
	parts := strings.Split(trimmed, "/")
	zone := parts[len(parts)-1]
	if zone == "" || !instanceZonePattern.MatchString(zone) {
		return "", false
	}
	return zone, true
}
