package parity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const fixtureRelative = "fixtures/relay-auth.json"

type runningServer struct {
	BaseURL string
	cmd     *exec.Cmd
	logs    *safeBuffer
	done    chan error
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(data)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (s *runningServer) stop() {
	if s == nil || s.cmd == nil || s.cmd.Process == nil {
		return
	}
	s.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		s.cmd.Process.Kill()
		<-s.done
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Dir(wd)
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func commonEnv(port int, dataDir string) []string {
	return []string{
		fmt.Sprintf("PORT=%d", port),
		fmt.Sprintf("ORCA_AUTH_ISSUER=http://127.0.0.1:%d", port),
		"ORCA_AUTH_ADMIN_SECRET=" + Secret,
		"ORCA_AUTH_EMAIL=" + Email,
		"ORCA_AUTH_USER_ID=" + UserID,
		"ORCA_AUTH_DATA_DIR=" + dataDir,
		"ORCA_AUTH_TRUST_PROXY=true",
	}
}

func modeEnv(mode string, provider *fakeProvider) []string {
	if mode != "upstream" {
		return nil
	}
	return []string{
		"ORCA_AUTH_UPSTREAM_ISSUER=" + provider.URL,
		"ORCA_AUTH_UPSTREAM_CLIENT_ID=" + UpstreamClientID,
		"ORCA_AUTH_UPSTREAM_ALLOW_ANY=true",
		"ORCA_AUTH_UPSTREAM_KEEP_SECRET_LOGIN=true",
	}
}

func startServer(t *testing.T, name string, command *exec.Cmd, port int, healthPath string, extraWait time.Duration) *runningServer {
	t.Helper()
	logs := &safeBuffer{}
	command.Stdout = logs
	command.Stderr = logs
	if err := command.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	server := &runningServer{
		BaseURL: fmt.Sprintf("http://127.0.0.1:%d", port),
		cmd:     command,
		logs:    logs,
		done:    make(chan error, 1),
	}
	go func() { server.done <- command.Wait() }()
	t.Cleanup(server.stop)
	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(20*time.Second + extraWait)
	for time.Now().Before(deadline) {
		select {
		case err := <-server.done:
			t.Fatalf("%s exited before becoming ready: %v\n%s", name, err, logs.String())
		default:
		}
		response, err := client.Get(server.BaseURL + healthPath)
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return server
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s did not become ready at %s\n%s", name, server.BaseURL, logs.String())
	return nil
}

func buildGoAuth(t *testing.T) string {
	t.Helper()
	root := moduleRoot(t)
	binary := filepath.Join(t.TempDir(), "relay-auth")
	goBinary, err := exec.LookPath("go")
	if err != nil {
		goBinary = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	command := exec.Command(goBinary, "build", "-o", binary, "./apps/relay-auth")
	command.Dir = root
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("build Go relay-auth: %v\n%s", err, output)
	}
	return binary
}

func startGoAuth(t *testing.T, binary, mode string, provider *fakeProvider) *runningServer {
	t.Helper()
	port := freePort(t)
	command := exec.Command(binary)
	command.Env = append(os.Environ(), commonEnv(port, t.TempDir())...)
	command.Env = append(command.Env, modeEnv(mode, provider)...)
	if provider != nil {
		command.Env = append(command.Env, "SSL_CERT_FILE="+provider.CertFile)
	}
	return startServer(t, "Go relay-auth", command, port, "/healthz", 0)
}

// referenceStatus reports whether the TypeScript reference can be started and
// returns the reason when it cannot.
func referenceStatus(t *testing.T) (node string, entry string, reason string) {
	t.Helper()
	root := moduleRoot(t)
	node, err := exec.LookPath("node")
	if err != nil {
		return "", "", "node is not installed (install Node >= 24 and run parity/scripts/install-reference.sh)"
	}
	entry = filepath.Join(root, "..", "cloud", "apps", "relay-auth", "dist", "index.js")
	if _, err := os.Stat(entry); err != nil {
		return node, entry, "TypeScript reference is not built: " + entry + " is missing (run parity/scripts/install-reference.sh)"
	}
	modules := filepath.Join(root, "..", "cloud", "node_modules")
	if _, err := os.Stat(modules); err != nil {
		return node, entry, "workspace dependencies are not installed in cloud/node_modules (run parity/scripts/install-reference.sh)"
	}
	return node, entry, ""
}

func startTSAuth(t *testing.T, node, entry, mode string, provider *fakeProvider) *runningServer {
	t.Helper()
	port := freePort(t)
	command := exec.Command(node, entry)
	command.Dir = filepath.Dir(filepath.Dir(entry))
	command.Env = append(os.Environ(), commonEnv(port, t.TempDir())...)
	command.Env = append(command.Env, modeEnv(mode, provider)...)
	if provider != nil {
		command.Env = append(command.Env, "NODE_EXTRA_CA_CERTS="+provider.CertFile)
	}
	return startServer(t, "TypeScript relay-auth", command, port, "/healthz", 0)
}

func fixturePath(t *testing.T) string {
	t.Helper()
	return filepath.Join(moduleRoot(t), "parity", fixtureRelative)
}

func loadFixture(t *testing.T) *Fixture {
	t.Helper()
	data, err := os.ReadFile(fixturePath(t))
	if err != nil {
		t.Skipf("golden fixtures are missing (%v); record them from the TypeScript reference with PARITY_RECORD=1 go test ./parity -run TestRecordReferenceFixtures", err)
	}
	var fixture Fixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatalf("parse fixtures: %v", err)
	}
	if len(fixture.Scenarios) == 0 {
		t.Fatalf("fixtures contain no scenarios")
	}
	return &fixture
}

func runMode(t *testing.T, server *runningServer, mode string, client *http.Client) map[string][]Observation {
	t.Helper()
	results := map[string][]Observation{}
	for _, scenario := range Scenarios() {
		if scenario.Mode != mode {
			continue
		}
		vars := BaseVars()
		vars["issuer"] = server.BaseURL
		observations, err := Execute(client, server.BaseURL, scenario, vars)
		if err != nil {
			t.Fatalf("%s: execute scenario %q: %v\nserver log:\n%s", mode, scenario.Name, err, server.logs.String())
		}
		results[scenario.Name] = observations
	}
	return results
}

func compare(t *testing.T, label, scenario string, want, got []Observation) {
	t.Helper()
	if len(want) != len(got) {
		t.Errorf("%s %s: step count differs: want %d, got %d", label, scenario, len(want), len(got))
		return
	}
	for index := range want {
		diffs := Diff(want[index], got[index])
		if len(diffs) == 0 {
			continue
		}
		t.Errorf("%s %s step %d differs:\n  %s\n  want: %s\n  got:  %s",
			label, scenario, index, strings.Join(diffs, "\n  "),
			CompactJSON(want[index]), CompactJSON(got[index]))
	}
}

func TestRecordReferenceFixtures(t *testing.T) {
	if os.Getenv("PARITY_RECORD") != "1" {
		t.Skip("recording disabled; run with PARITY_RECORD=1 to refresh fixtures from the TypeScript reference")
	}
	node, entry, reason := referenceStatus(t)
	if reason != "" {
		t.Fatalf("cannot record fixtures: %s", reason)
	}
	provider := startFakeProvider(t)
	scenarios := Scenarios()
	fixture := Fixture{
		Reference: "cloud/apps/relay-auth (TypeScript)",
		Note:      "Recorded by PARITY_RECORD=1 go test ./parity -run TestRecordReferenceFixtures. Random tokens, keys, UUIDs and timestamps are normalised; loopback origins are replaced with <origin>.",
		Scenarios: map[string][]Observation{},
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, mode := range []string{"secret", "upstream"} {
		hasMode := false
		for _, scenario := range scenarios {
			if scenario.Mode == mode {
				hasMode = true
			}
		}
		if !hasMode {
			continue
		}
		server := startTSAuth(t, node, entry, mode, provider)
		results := runMode(t, server, mode, client)
		for name, observations := range results {
			fixture.Scenarios[name] = observations
		}
	}
	path := fixturePath(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create fixtures dir: %v", err)
	}
	data, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		t.Fatalf("marshal fixtures: %v", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write fixtures: %v", err)
	}
	t.Logf("recorded %d scenarios to %s", len(fixture.Scenarios), path)
}

func upstreamGoSkipReason() string {
	if runtime.GOOS == "darwin" {
		return "Go on darwin loads roots through the Security framework and ignores SSL_CERT_FILE, so the fake HTTPS OIDC provider's self-signed CA cannot be trusted without product-level transport injection; upstream OIDC scenarios are recorded from the TypeScript reference and verified against Go on Linux, where SSL_CERT_FILE is honoured"
	}
	return ""
}

func TestGoMatchesReferenceFixtures(t *testing.T) {
	fixture := loadFixture(t)
	binary := buildGoAuth(t)
	provider := startFakeProvider(t)
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, mode := range []string{"secret", "upstream"} {
		mode := mode
		t.Run("mode="+mode, func(t *testing.T) {
			hasMode := false
			for _, scenario := range Scenarios() {
				if scenario.Mode == mode {
					hasMode = true
				}
			}
			if !hasMode {
				t.Skipf("no scenarios for mode %q", mode)
			}
			if mode == "upstream" {
				if reason := upstreamGoSkipReason(); reason != "" {
					t.Skip(reason)
				}
			}
			server := startGoAuth(t, binary, mode, provider)
			results := runMode(t, server, mode, client)
			for _, scenario := range Scenarios() {
				if scenario.Mode != mode {
					continue
				}
				want, ok := fixture.Scenarios[scenario.Name]
				if !ok {
					t.Errorf("fixture has no scenario %q", scenario.Name)
					continue
				}
				compare(t, "Go vs fixture", scenario.Name, want, results[scenario.Name])
			}
		})
	}
}

func TestLiveReferenceMatchesFixtures(t *testing.T) {
	fixture := loadFixture(t)
	node, entry, reason := referenceStatus(t)
	if reason != "" {
		t.Skipf("TypeScript reference unavailable: %s", reason)
	}
	binary := buildGoAuth(t)
	provider := startFakeProvider(t)
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, mode := range []string{"secret", "upstream"} {
		mode := mode
		t.Run("mode="+mode, func(t *testing.T) {
			hasMode := false
			for _, scenario := range Scenarios() {
				if scenario.Mode == mode {
					hasMode = true
				}
			}
			if !hasMode {
				t.Skipf("no scenarios for mode %q", mode)
			}
			tsServer := startTSAuth(t, node, entry, mode, provider)
			tsResults := runMode(t, tsServer, mode, client)
			var goResults map[string][]Observation
			if mode != "upstream" || upstreamGoSkipReason() == "" {
				goServer := startGoAuth(t, binary, mode, provider)
				goResults = runMode(t, goServer, mode, client)
			} else {
				t.Logf("skipping Go leg: %s", upstreamGoSkipReason())
			}
			for _, scenario := range Scenarios() {
				if scenario.Mode != mode {
					continue
				}
				compare(t, "TypeScript vs fixture", scenario.Name, fixture.Scenarios[scenario.Name], tsResults[scenario.Name])
				if goResults != nil {
					compare(t, "Go vs TypeScript", scenario.Name, tsResults[scenario.Name], goResults[scenario.Name])
				}
			}
		})
	}
}
