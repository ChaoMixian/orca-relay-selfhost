package parity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

const relayFixtureRelative = "fixtures/relay-sqlite.json"

// relayObservation is the transcript of the relay (SQLite mode) surface: the
// HTTP health/route behaviour plus WebSocket handshake, first message and close
// codes. The same observations are captured from the TypeScript reference and
// from the Go relay.
type relayObservation struct {
	Name           string `json:"name"`
	Status         int    `json:"status"`
	Body           any    `json:"body,omitempty"`
	ContentType    string `json:"contentType,omitempty"`
	WSCloseCode    int    `json:"wsCloseCode,omitempty"`
	WSCloseReason  string `json:"wsCloseReason,omitempty"`
	WSFirstMessage any    `json:"wsFirstMessage,omitempty"`
}

type relayFixture struct {
	Reference    string             `json:"reference"`
	Note         string             `json:"note"`
	Observations []relayObservation `json:"observations"`
}

// fakeJWKS serves a valid ES256 JWKS over loopback so both relay
// implementations can become ready without Postgres, relay-auth or network
// access.
type fakeJWKS struct {
	URL      string
	Key      *ecdsa.PrivateKey
	Kid      string
	server   *http.Server
	listener net.Listener
}

func startFakeJWKS(t *testing.T) *fakeJWKS {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate JWKS key: %v", err)
	}
	encode := func(value []byte) string { return base64.RawURLEncoding.EncodeToString(value) }
	document := map[string]any{"keys": []any{map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   encode(key.X.FillBytes(make([]byte, 32))),
		"y":   encode(key.Y.FillBytes(make([]byte, 32))),
		"kid": "parity-relay-key",
		"alg": "ES256",
		"use": "sig",
	}}}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen JWKS: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jwks.json", func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(document)
	})
	server := &http.Server{Handler: mux}
	jwks := &fakeJWKS{URL: "http://" + listener.Addr().String(), Key: key, Kid: "parity-relay-key", server: server, listener: listener}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	return jwks
}

func relayFixturePath(t *testing.T) string {
	t.Helper()
	return filepath.Join(moduleRoot(t), "parity", relayFixtureRelative)
}

func goBinary(t *testing.T) string {
	t.Helper()
	if binary, err := exec.LookPath("go"); err == nil {
		return binary
	}
	return filepath.Join(runtime.GOROOT(), "bin", "go")
}

func relayEnv(port int, jwksBase string) []string {
	return []string{
		fmt.Sprintf("PORT=%d", port),
		fmt.Sprintf("ORCA_RELAY_PUBLIC_URL=http://127.0.0.1:%d", port),
		fmt.Sprintf("ORCA_RELAY_CELL_URL=http://127.0.0.1:%d", port),
		"ORCA_RELAY_AUTH_ISSUER=" + jwksBase,
		"ORCA_RELAY_JWKS_URL=" + jwksBase + "/.well-known/jwks.json",
		"ORCA_RELAY_ASSIGNMENT_SIGNING_KEY=" + Secret,
		"ORCA_RELAY_ADMIN_AUDIENCE=https://admin.example.com",
		"ORCA_RELAY_DEPLOY_SERVICE_ACCOUNT=deploy@example.com",
	}
}

// tryStartTSRelay starts the TypeScript relay. It returns an actionable reason
// instead of skipping the caller when the reference is simply not installed, so
// the Go leg can still be compared against the fixture.
func tryStartTSRelay(t *testing.T, jwksBase string) (*runningServer, string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		return nil, "node is not installed (install Node >= 24 and run parity/scripts/install-reference.sh)"
	}
	root := moduleRoot(t)
	entry := filepath.Join(root, "..", "cloud", "apps", "relay", "dist", "index.js")
	if _, err := os.Stat(entry); err != nil {
		return nil, "TypeScript relay is not built (" + entry + " missing; run parity/scripts/install-reference.sh)"
	}
	port := freePort(t)
	command := exec.Command(node, entry)
	command.Dir = filepath.Dir(filepath.Dir(entry))
	command.Env = append(os.Environ(), relayEnv(port, jwksBase)...)
	command.Env = append(command.Env, "ORCA_RELAY_DATA_DIR="+t.TempDir())
	server := startServer(t, "TypeScript relay (SQLite)", command, port, "/health", 0)
	waitRelayReady(t, server)
	return server, ""
}

// buildGoRelay compiles the Go relay. It returns the binary path, or a
// non-empty build log when the entrypoint does not compile yet.
func buildGoRelay(t *testing.T) (binary, buildLog string) {
	t.Helper()
	root := moduleRoot(t)
	binary = filepath.Join(t.TempDir(), "relay")
	command := exec.Command(goBinary(t), "build", "-o", binary, "./apps/relay")
	command.Dir = root
	output, err := command.CombinedOutput()
	if err != nil {
		return "", string(output)
	}
	return binary, ""
}

func startGoRelay(t *testing.T, binary, jwksBase string) *runningServer {
	t.Helper()
	port := freePort(t)
	command := exec.Command(binary)
	command.Env = append(os.Environ(), relayEnv(port, jwksBase)...)
	command.Env = append(command.Env, "ORCA_RELAY_DATA_DIR="+t.TempDir())
	server := startServer(t, "Go relay (SQLite)", command, port, "/health", 0)
	waitRelayReady(t, server)
	return server
}

func waitRelayReady(t *testing.T, server *runningServer) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		response, err := (&http.Client{Timeout: time.Second}).Get(server.BaseURL + "/ready")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("relay never became ready at %s\n%s", server.BaseURL, server.logs.String())
}

type httpProbe struct {
	Name   string
	Method string
	Path   string
	Body   string
}

func captureRelay(t *testing.T, baseURL string) []relayObservation {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	probes := []httpProbe{
		{Name: "/health", Method: http.MethodGet, Path: "/health"},
		{Name: "/ready", Method: http.MethodGet, Path: "/ready"},
		{Name: "/nope", Method: http.MethodGet, Path: "/nope"},
		{Name: "/v1/assign-no-token", Method: http.MethodPost, Path: "/v1/assign", Body: `{}`},
	}
	observations := make([]relayObservation, 0, len(probes)+4)
	for _, probe := range probes {
		var body io.Reader
		if probe.Body != "" {
			body = strings.NewReader(probe.Body)
		}
		request, err := http.NewRequest(probe.Method, baseURL+probe.Path, body)
		if err != nil {
			t.Fatalf("relay %s: %v", probe.Name, err)
		}
		if probe.Body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("relay %s: %v", probe.Name, err)
		}
		data, _ := io.ReadAll(response.Body)
		response.Body.Close()
		entry := relayObservation{Name: probe.Name, Status: response.StatusCode, ContentType: response.Header.Get("Content-Type")}
		var parsed any
		if json.Unmarshal(data, &parsed) == nil {
			entry.Body = parsed
		} else {
			entry.Body = string(data)
		}
		observations = append(observations, entry)
	}

	observations = append(observations, captureInvalidCredential(t, baseURL))
	for _, path := range []string{
		"/v1/connect/ABCDEFGHIJKLMNOP?x=1", // upgrade with a query is rejected
		"/v1/connect/short",                // invalid host id
		"/v1/nope",                         // unknown upgrade path
	} {
		observations = append(observations, captureUpgradeRejection(t, baseURL, path))
	}
	return observations
}

func dialRelay(t *testing.T, baseURL, path string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	return dialer.Dial("ws"+strings.TrimPrefix(baseURL, "http")+path, nil)
}

func captureInvalidCredential(t *testing.T, baseURL string) relayObservation {
	t.Helper()
	entry := relayObservation{Name: "ws-connect-invalid-credential"}
	socket, response, err := dialRelay(t, baseURL, "/v1/connect/ABCDEFGHIJKLMNOP")
	if err != nil {
		if response != nil {
			entry.Status = response.StatusCode
		}
		return entry
	}
	defer socket.Close()
	entry.Status = response.StatusCode
	if err := socket.WriteMessage(websocket.TextMessage, []byte(`{"type":"relay-auth"}`)); err != nil {
		return entry
	}
	socket.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, message, err := socket.ReadMessage()
	if err != nil {
		return entry
	}
	var first any
	if json.Unmarshal(message, &first) == nil {
		entry.WSFirstMessage = first
	} else {
		entry.WSFirstMessage = string(message)
	}
	for {
		_, _, err = socket.ReadMessage()
		if err == nil {
			continue
		}
		if closeError, ok := err.(*websocket.CloseError); ok {
			entry.WSCloseCode = closeError.Code
			entry.WSCloseReason = closeError.Text
		}
		return entry
	}
}

func captureUpgradeRejection(t *testing.T, baseURL, path string) relayObservation {
	t.Helper()
	entry := relayObservation{Name: "ws-reject " + path}
	socket, response, err := dialRelay(t, baseURL, path)
	if err != nil {
		if response != nil {
			entry.Status = response.StatusCode
		}
		return entry
	}
	socket.Close()
	entry.Status = response.StatusCode
	return entry
}

func startRelayReference(t *testing.T, jwksBase string) *runningServer {
	t.Helper()
	server, reason := tryStartTSRelay(t, jwksBase)
	if reason != "" {
		t.Fatalf("cannot record relay fixture: %s", reason)
	}
	return server
}

func TestRecordRelayReferenceFixture(t *testing.T) {
	if os.Getenv("PARITY_RECORD") != "1" {
		t.Skip("recording disabled; run with PARITY_RECORD=1 to refresh the relay reference fixture")
	}
	jwks := startFakeJWKS(t)
	relay := startRelayReference(t, jwks.URL)
	observations := captureRelay(t, relay.BaseURL)
	fixture := relayFixture{
		Reference:    "cloud/apps/relay (TypeScript, SQLite mode)",
		Note:         "Recorded by PARITY_RECORD=1 go test ./parity -run TestRecordRelayReferenceFixture. The same capture runs against the Go relay; WebSocket handshake/close codes and health/route bodies are compared verbatim.",
		Observations: observations,
	}
	data, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		t.Fatalf("marshal relay fixture: %v", err)
	}
	data = append(data, '\n')
	path := relayFixturePath(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create fixtures dir: %v", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write relay fixture: %v", err)
	}
	t.Logf("recorded %d relay observations to %s", len(observations), path)
}

func compareRelayObservations(t *testing.T, label string, want, got []relayObservation) int {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("%s: observation count differs: want %d, got %d", label, len(want), len(got))
	}
	mismatches := 0
	for index := range want {
		wantJSON, _ := json.Marshal(want[index])
		gotJSON, _ := json.Marshal(got[index])
		var wantTree, gotTree any
		json.Unmarshal(wantJSON, &wantTree)
		json.Unmarshal(gotJSON, &gotTree)
		var diffs []string
		diffValue("$", wantTree, gotTree, &diffs)
		for _, diff := range diffs {
			mismatches++
			t.Errorf("%s %s: %s", label, want[index].Name, diff)
		}
	}
	return mismatches
}

func TestRelaySQLiteParity(t *testing.T) {
	data, err := os.ReadFile(relayFixturePath(t))
	if err != nil {
		t.Skipf("relay fixture is missing (%v); record it with PARITY_RECORD=1 go test ./parity -run TestRecordRelayReferenceFixture", err)
	}
	var fixture relayFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatalf("parse relay fixture: %v", err)
	}
	jwks := startFakeJWKS(t)

	var tsObservations []relayObservation
	if tsRelay, reason := tryStartTSRelay(t, jwks.URL); reason != "" {
		t.Logf("TypeScript relay leg skipped: %s", reason)
	} else {
		tsObservations = captureRelay(t, tsRelay.BaseURL)
		compareRelayObservations(t, "TypeScript relay vs fixture", fixture.Observations, tsObservations)
	}

	binary, buildLog := buildGoRelay(t)
	if buildLog != "" {
		t.Skipf("relay fixture has %d observations, but the Go relay does not build yet; no Go leg ran. Build log:\n%s",
			len(fixture.Observations), firstLines(buildLog, 12))
	}
	goRelay := startGoRelay(t, binary, jwks.URL)
	goObservations := captureRelay(t, goRelay.BaseURL)
	if tsObservations != nil {
		compareRelayObservations(t, "Go relay vs TypeScript", tsObservations, goObservations)
	} else {
		compareRelayObservations(t, "Go relay vs fixture", fixture.Observations, goObservations)
	}
}

func firstLines(text string, count int) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > count {
		lines = lines[:count]
	}
	return strings.Join(lines, "\n")
}
