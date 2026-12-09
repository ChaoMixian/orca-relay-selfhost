package main

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

type runnerCall struct {
	file          string
	args          []string
	environment   []string
	captureStdout bool
}

func testRunner(t *testing.T, calls *[]runnerCall) *FenceOperationRunner {
	t.Helper()
	metadata := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			_, _ = w.Write([]byte(`{"access_token":"test-access-token-0123456789"}`))
		case r.URL.Path == "/email":
			_, _ = w.Write([]byte("broker@project.iam.gserviceaccount.com\n"))
		case strings.HasPrefix(r.URL.Path, "/identity"):
			if r.URL.Query().Get("audience") != "https://relay.example/v1/admin/drain" || r.URL.Query().Get("format") != "full" {
				t.Errorf("identity query = %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte("header.payload.signature"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(metadata.Close)
	return &FenceOperationRunner{
		Metadata: &MetadataClient{Client: metadata.Client(), Root: metadata.URL},
		Runner: func(file string, args []string, environment []string, captureStdout bool) ([]byte, error) {
			*calls = append(*calls, runnerCall{file: file, args: append([]string(nil), args...), environment: append([]string(nil), environment...), captureStdout: captureStdout})
			if file == "terraform" && len(args) >= 3 && args[1] == "output" {
				return []byte(`{"cells":[]}` + "\n"), nil
			}
			return nil, nil
		},
	}
}

func TestRunSourceFenceArguments(t *testing.T) {
	config := testConfig()
	var calls []runnerCall
	runner := testRunner(t, &calls)
	if err := runner.RunSourceFence(config, []string{"cell-b", "cell-a"}); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 {
		t.Fatalf("calls = %+v", calls)
	}
	if calls[0].file != "terraform" || !reflect.DeepEqual(calls[0].args, []string{"-chdir=infra/terraform", "init", "-input=false", "-backend-config=backend/production.hcl"}) {
		t.Fatalf("init = %+v", calls[0])
	}
	if calls[1].file != "terraform" || !reflect.DeepEqual(calls[1].args, []string{"-chdir=infra/terraform", "output", "-json", "relay_gce_cell_deployments"}) || !calls[1].captureStdout {
		t.Fatalf("output = %+v", calls[1])
	}
	topologyFile := ""
	for i, arg := range calls[2].args {
		if arg == "--topology-file" && i+1 < len(calls[2].args) {
			topologyFile = calls[2].args[i+1]
		}
	}
	if !strings.HasSuffix(topologyFile, "topology.json") {
		t.Fatalf("topology file = %q", topologyFile)
	}
	want := []string{
		"dev/scripts/deploy-relay-gce-multi-target.mjs",
		"--project", "relay-prod",
		"--director-origin", "https://relay.example",
		"--admin-audience", "https://relay.example/v1/admin/drain",
		"--topology-file", topologyFile,
		"--source-cell-id", "source-cell",
		"--target-cell-ids", "cell-a,cell-b",
		"--unobserved-connection-bound", "10",
		"--runtime-service-account", "runtime@project.iam.gserviceaccount.com",
		"--environment", "production",
		"--fence-commit", strings.Repeat("a", 40),
		"--terraform-dir", "infra/terraform",
		"--terraform-var-file", "environments/production.tfvars",
		"--connection-ceiling", "600",
		"--minimum-lease-remaining-ms", "600000",
		"--mode", "fence-source",
	}
	if calls[2].file != "node" || !reflect.DeepEqual(calls[2].args, want) {
		t.Fatalf("node args =\n%v\nwant\n%v", calls[2].args, want)
	}
	environment := strings.Join(calls[2].environment, "\n")
	for _, entry := range []string{
		"IAC_TOOL=terraform",
		"ORCA_RELAY_ADMIN_ID_TOKEN=header.payload.signature",
		"ORCA_RELAY_FENCE_MUTATION_ID_TOKEN=header.payload.signature",
		"ORCA_RELAY_FENCE_IMAGE_COMMIT=" + strings.Repeat("a", 40),
	} {
		if !strings.Contains(environment, entry) {
			t.Fatalf("environment missing %q", entry)
		}
	}
}

func TestRunTargetSupersessionArguments(t *testing.T) {
	config := testConfig()
	var calls []runnerCall
	runner := testRunner(t, &calls)
	recovery := &CompletedFenceRecovery{
		AttemptID:                      "123e4567-e89b-12d3-a456-426614174000",
		FenceCommit:                    strings.Repeat("a", 40),
		GCEOperation:                   "operation-1",
		TerraformStateSerial:           42,
		PlanObjectGeneration:           "7",
		TerraformStateObjectGeneration: "8",
		TerraformStateObjectSha256:     strings.Repeat("d", 64),
	}
	if err := runner.RunTargetSupersession(config, recovery); err != nil {
		t.Fatal(err)
	}
	args := calls[2].args
	tail := []string{
		"--failed-target-cell-id", "failed-cell",
		"--replacement-target-cell-id", "replacement-cell",
		"--mode", "supersede-target",
		"--completed-fence-attempt-id", recovery.AttemptID,
		"--completed-fence-commit", recovery.FenceCommit,
		"--completed-fence-operation", "operation-1",
		"--completed-fence-state-serial", "42",
		"--completed-fence-plan-generation", "7",
		"--completed-fence-state-generation", "8",
		"--completed-fence-state-sha256", strings.Repeat("d", 64),
		"--fence-broker-service-account", "broker@project.iam.gserviceaccount.com",
	}
	if !reflect.DeepEqual(args[len(args)-len(tail):], tail) {
		t.Fatalf("tail = %v", args[len(args)-len(tail):])
	}
	targets := ""
	for i, arg := range args {
		if arg == "--target-cell-ids" && i+1 < len(args) {
			targets = args[i+1]
		}
	}
	if targets != "failed-cell,replacement-cell" {
		t.Fatalf("targets = %q", targets)
	}
}

func TestFenceChildEnvironmentOverrides(t *testing.T) {
	config := testConfig()
	environment := fenceChildEnvironment(config, "read", "mutate", []string{"PATH=/bin", "IAC_TOOL=old", "KEEP=yes"})
	joined := strings.Join(environment, "\n")
	if !strings.Contains(joined, "PATH=/bin") || !strings.Contains(joined, "KEEP=yes") {
		t.Fatalf("environment = %v", environment)
	}
	if !strings.Contains(joined, "IAC_TOOL=terraform") || strings.Contains(joined, "IAC_TOOL=old") {
		t.Fatalf("override = %v", environment)
	}
}

func TestMaxOutputBytes(t *testing.T) {
	buffer := limitedBuffer(4)
	if _, err := buffer.Write([]byte("abcd")); err != nil {
		t.Fatal(err)
	}
	if _, err := buffer.Write([]byte("e")); err == nil {
		t.Fatal("limit not enforced")
	}
}
