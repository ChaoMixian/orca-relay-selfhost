package cell

// Port of cloud/apps/relay/src/cell/cell-heartbeat-client.ts.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/identity"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// ConnectionCounts is the cell heartbeat's connection slice.
type ConnectionCounts struct {
	TotalConnections        int64
	InFlightConnections     int64
	ReservedConnectionUnits int64
	EnforcedConnectionUnits int64
	InclusionWatermark      *int64
}

// RegionalRehomeSafetySnapshot mirrors the observability snapshot.
type RegionalRehomeSafetySnapshot struct {
	ObservedAt                      int64 `json:"observedAt"`
	SQLFailures                     int64 `json:"sqlFailures"`
	Reconnects                      int64 `json:"reconnects"`
	ControlActivityRecoveryFailures int64 `json:"controlActivityRecoveryFailures"`
	DatabasePoolWaiting             int64 `json:"databasePoolWaiting"`
	DatabasePoolWaitersMax          int64 `json:"databasePoolWaitersMax"`
	DatabasePoolWaitMsMax           int64 `json:"databasePoolWaitMsMax"`
}

// HeartbeatConfig is the config subset the heartbeat reads.
type HeartbeatConfig struct {
	Role                         string
	DirectorURL                  string
	HeartbeatAudience            string
	CellID                       string
	CellURL                      string
	Region                       *relaycontract.RelayRegion
	ConnectionHardCap            *int64
	ConnectionUnobservedBound    *int64
	RehomeAudience               string
	RehomeDirectorServiceAccount string
}

// HeartbeatClientOptions configures the heartbeat.
type HeartbeatClientOptions struct {
	Ready                func() (bool, error)
	ObservedRequests     func() int64
	ConnectionCounts     func() ConnectionCounts
	RegionalRehomeSafety func() RegionalRehomeSafetySnapshot
	HTTPClient           *http.Client
	IdentityToken        func(ctx context.Context, audience string) (string, error)
	Now                  func() int64
	Incarnation          string
	IntervalMs           int64
}

// CellHeartbeatClient is a running heartbeat.
type CellHeartbeatClient struct {
	Send func()
	Stop func()
}

// StartCellHeartbeat starts the cell heartbeat, or returns nil when this is not
// a cell with a director.
func StartCellHeartbeat(config HeartbeatConfig, options HeartbeatClientOptions) *CellHeartbeatClient {
	if config.Role != "cell" || config.DirectorURL == "" || config.HeartbeatAudience == "" {
		return nil
	}
	client := options.HTTPClient
	if client == nil {
		client = &http.Client{}
	}
	tokenProvider := options.IdentityToken
	if tokenProvider == nil {
		tokenProvider = func(ctx context.Context, audience string) (string, error) {
			return identity.GoogleMetadataIdentityToken(ctx, audience, client)
		}
	}
	now := options.Now
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	startedAt := now()
	cellIncarnation := options.Incarnation
	if cellIncarnation == "" {
		cellIncarnation = randomUUID()
	}
	var mu sync.Mutex
	stopped := false
	inFlight := false

	send := func() error {
		mu.Lock()
		if stopped || inFlight {
			mu.Unlock()
			return nil
		}
		inFlight = true
		mu.Unlock()
		defer func() {
			mu.Lock()
			inFlight = false
			mu.Unlock()
		}()
		token, err := tokenProvider(context.Background(), config.HeartbeatAudience)
		if err != nil {
			logHeartbeatFailure(err)
			return err
		}
		ready, err := options.Ready()
		if err != nil {
			logHeartbeatFailure(err)
			return err
		}
		var connectionCounts *ConnectionCounts
		if config.ConnectionHardCap != nil {
			counts := options.ConnectionCounts()
			connectionCounts = &counts
		}
		region := relaycontract.RELAY_DEFAULT_REGION
		if config.Region != nil {
			region = *config.Region
		}
		body := map[string]any{
			"v":                1,
			"cellId":           config.CellID,
			"cellUrl":          config.CellURL,
			"region":           region,
			"cellIncarnation":  cellIncarnation,
			"startedAt":        startedAt,
			"ready":            ready,
			"observedRequests": options.ObservedRequests(),
		}
		if connectionCounts != nil {
			body["totalConnections"] = connectionCounts.TotalConnections
			body["inFlightConnections"] = connectionCounts.InFlightConnections
			body["reservedConnectionUnits"] = connectionCounts.ReservedConnectionUnits
			body["enforcedConnectionUnits"] = connectionCounts.EnforcedConnectionUnits
			if connectionCounts.InclusionWatermark != nil {
				body["connectionInclusionWatermark"] = *connectionCounts.InclusionWatermark
			}
			body["connectionHardCap"] = *config.ConnectionHardCap
			if config.ConnectionUnobservedBound != nil {
				body["connectionUnobservedBound"] = *config.ConnectionUnobservedBound
			}
		}
		if err := postJSON(client, config.DirectorURL, "/v1/admin/cell-heartbeat", token, body); err != nil {
			logHeartbeatFailure(err)
			return err
		}
		if options.RegionalRehomeSafety != nil {
			protocol := int64(0)
			if config.RehomeAudience != "" && config.RehomeDirectorServiceAccount != "" {
				protocol = 3
			}
			statusBody := map[string]any{
				"v":                      1,
				"cellId":                 config.CellID,
				"cellIncarnation":        cellIncarnation,
				"regionalRehomeProtocol": protocol,
				"safety":                 options.RegionalRehomeSafety(),
			}
			status, err := postJSONStatus(client, config.DirectorURL, "/v1/admin/cell-rehome-status", token, statusBody)
			if err != nil {
				logHeartbeatFailure(err)
				return err
			}
			if status < 200 || status >= 300 {
				if status != http.StatusNotFound {
					failure := fmt.Errorf("director_rehome_status_%d", status)
					logHeartbeatFailure(failure)
					return failure
				}
			}
		}
		return nil
	}

	interval := options.IntervalMs
	if interval == 0 {
		interval = 15_000
	}
	ticker := time.NewTicker(time.Duration(interval) * time.Millisecond)
	stopCh := make(chan struct{})
	var once sync.Once
	go func() {
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				_ = send()
			}
		}
	}()
	go func() { _ = send() }()
	return &CellHeartbeatClient{
		Send: func() { _ = send() },
		Stop: func() {
			once.Do(func() {
				mu.Lock()
				stopped = true
				mu.Unlock()
				ticker.Stop()
				close(stopCh)
			})
		},
	}
}

func postJSON(client *http.Client, baseURL, path, token string, body any) error {
	status, err := postJSONStatus(client, baseURL, path, token, body)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("director_heartbeat_%d", status)
	}
	return nil
}

func postJSONStatus(client *http.Client, baseURL, path, token string, body any) (int, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return 0, err
	}
	reference, _ := url.Parse(path)
	requestURL := base.ResolveReference(reference)
	encoded, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL.String(), bytes.NewReader(encoded))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	return response.StatusCode, nil
}

func logHeartbeatFailure(err error) {
	message := ""
	if err != nil {
		message = err.Error()
	}
	fmt.Fprintln(os.Stderr, "[orca-relay] cell heartbeat failed "+message)
}

func randomUUID() string {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(bytes[:])
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:32]
}
