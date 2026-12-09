package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeLease struct {
	acquireErr   error
	releaseErr   error
	acquired     bool
	released     bool
	operationID  string
	requestJSON  string
	expected     *ExpectedLease
	acquireCalls int
}

func (f *fakeLease) Acquire(operationID string, requestJSON []byte, expected *ExpectedLease) (MutationLease, error) {
	f.acquireCalls++
	if f.acquireErr != nil {
		return MutationLease{}, f.acquireErr
	}
	f.acquired = true
	f.operationID = operationID
	f.requestJSON = string(requestJSON)
	f.expected = expected
	return MutationLease{Generation: "1"}, nil
}

func (f *fakeLease) Release(MutationLease) error {
	if f.releaseErr != nil {
		return f.releaseErr
	}
	f.released = true
	return nil
}

func testConfig() Config {
	return Config{
		Port:                      8080,
		Project:                   "relay-prod",
		StateBucket:               "bucket",
		LeaseObject:               "lease",
		DirectorOrigin:            "https://relay.example",
		AdminAudience:             "https://relay.example/v1/admin/drain",
		RequesterServiceAccount:   "requester@project.iam.gserviceaccount.com",
		RuntimeServiceAccount:     "runtime@project.iam.gserviceaccount.com",
		SourceCellID:              "source-cell",
		FailedTargetCellID:        "failed-cell",
		ReplacementTargetCellID:   "replacement-cell",
		ImageCommit:               strings.Repeat("a", 40),
		TerraformDir:              "infra/terraform",
		UnobservedConnectionBound: 10,
		ConnectionCeiling:         600,
	}
}

func post(t *testing.T, endpoint, body string) *http.Response {
	t.Helper()
	response, err := http.Post(endpoint+"/v1/fence-source", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func readAll(t *testing.T, response *http.Response) string {
	t.Helper()
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestHealthAndRouting(t *testing.T) {
	config := testConfig()
	server := httptest.NewServer(NewAppWithDependencies(config, &AppDependencies{Lease: &fakeLease{}}))
	defer server.Close()

	response, err := http.Get(server.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body := readAll(t, response)
	if response.StatusCode != 200 || body != `{"ok":true,"fenceCommit":"`+config.ImageCommit+`"}` {
		t.Fatalf("health = %d %q", response.StatusCode, body)
	}
	if contentType := response.Header.Get("Content-Type"); contentType != "application/json; charset=UTF-8" {
		t.Fatalf("content-type = %q", contentType)
	}

	response, err = http.Post(server.URL+"/healthz", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	body = readAll(t, response)
	if response.StatusCode != 404 || body != "404 Not Found" {
		t.Fatalf("wrong method = %d %q", response.StatusCode, body)
	}

	response, err = http.Get(server.URL + "/nope")
	if err != nil {
		t.Fatal(err)
	}
	if body = readAll(t, response); response.StatusCode != 404 || body != "404 Not Found" {
		t.Fatalf("unknown = %d %q", response.StatusCode, body)
	}

	response, err = http.Get(server.URL + "/healthz/")
	if err != nil {
		t.Fatal(err)
	}
	if body = readAll(t, response); response.StatusCode != 200 {
		t.Fatalf("trailing slash = %d %q", response.StatusCode, body)
	}
}

func TestFenceSourceValidation(t *testing.T) {
	config := testConfig()
	lease := &fakeLease{}
	server := httptest.NewServer(NewAppWithDependencies(config, &AppDependencies{Lease: lease}))
	defer server.Close()

	valid := `{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["cell-a"],"confirmation":"FENCE_SOURCE"}`
	invalidBodies := []string{
		``,
		`null`,
		`[]`,
		`{}`,
		`{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["cell-a"],"confirmation":"FENCE_SOURCE","extra":1}`,
		`{"v":2,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["cell-a"],"confirmation":"FENCE_SOURCE"}`,
		`{"v":1,"operationId":"short","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["cell-a"],"confirmation":"FENCE_SOURCE"}`,
		`{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["source-cell"],"confirmation":"FENCE_SOURCE"}`,
		`{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["cell-a","cell-a"],"confirmation":"FENCE_SOURCE"}`,
		`{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":[],"confirmation":"FENCE_SOURCE"}`,
		`{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["Cell-A"],"confirmation":"FENCE_SOURCE"}`,
		`{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["cell-a"],"confirmation":"SUPERSEDE_TARGET"}`,
		`{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["cell-a"],"expectedLease":{"generation":"1","operationId":"other-op-1","requestDigest":"` + strings.Repeat("b", 64) + `"},"confirmation":"FENCE_SOURCE"}`,
		`{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["cell-a"],"expectedLease":{"generation":"0","operationId":"op-12345678","requestDigest":"` + strings.Repeat("b", 64) + `"},"confirmation":"FENCE_SOURCE"}`,
	}
	for _, body := range invalidBodies {
		response := post(t, server.URL, body)
		if response.StatusCode != 400 || readAll(t, response) != `{"error":"invalid_request"}` {
			t.Fatalf("body %q accepted: %d", body, response.StatusCode)
		}
	}
	if lease.acquireCalls != 0 {
		t.Fatal("invalid request reached the lease")
	}

	mismatch := strings.Replace(valid, config.ImageCommit, strings.Repeat("c", 40), 1)
	response := post(t, server.URL, mismatch)
	if response.StatusCode != 409 || readAll(t, response) != `{"error":"fence_commit_mismatch"}` {
		t.Fatalf("mismatch = %d", response.StatusCode)
	}
	_ = valid
}

func TestFenceSourceSuccess(t *testing.T) {
	config := testConfig()
	lease := &fakeLease{}
	var fenced []string
	server := httptest.NewServer(NewAppWithDependencies(config, &AppDependencies{
		Lease: lease,
		FenceSource: func(got Config, targetCellIDs []string) error {
			if got.ImageCommit != config.ImageCommit {
				t.Fatalf("config = %+v", got)
			}
			fenced = append([]string(nil), targetCellIDs...)
			return nil
		},
	}))
	defer server.Close()

	body := `{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["cell-b","cell-a"],"confirmation":"FENCE_SOURCE"}`
	response := post(t, server.URL, body)
	responseBody := readAll(t, response)
	want := `{"ok":true,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `"}`
	if response.StatusCode != 200 || responseBody != want {
		t.Fatalf("response = %d %q", response.StatusCode, responseBody)
	}
	if strings.Join(fenced, ",") != "cell-b,cell-a" {
		t.Fatalf("fenced = %v", fenced)
	}
	if !lease.released {
		t.Fatal("lease not released")
	}
	canonical := `{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["cell-b","cell-a"],"confirmation":"FENCE_SOURCE"}`
	if lease.requestJSON != canonical {
		t.Fatalf("digest input = %s", lease.requestJSON)
	}
}

func TestSupersedeSuccessAndConflict(t *testing.T) {
	config := testConfig()
	lease := &fakeLease{}
	var recovery *CompletedFenceRecovery
	server := httptest.NewServer(NewAppWithDependencies(config, &AppDependencies{
		Lease: lease,
		Supersede: func(got Config, value *CompletedFenceRecovery) error {
			recovery = value
			return nil
		},
	}))
	defer server.Close()

	attemptID := "123e4567-e89b-12d3-a456-426614174000"
	digest := strings.Repeat("b", 64)
	stateSHA := strings.Repeat("d", 64)
	body := `{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit +
		`","completedFenceRecovery":{"attemptId":"` + attemptID + `","fenceCommit":"` + config.ImageCommit +
		`","gceOperation":"operation-1","terraformStateSerial":42,"planObjectGeneration":"7","terraformStateObjectGeneration":"8","terraformStateObjectSha256":"` + stateSHA +
		`"},"expectedLease":{"generation":"3","operationId":"op-12345678","requestDigest":"` + digest +
		`"},"confirmation":"SUPERSEDE_TARGET"}`
	response, err := http.Post(server.URL+"/v1/supersede-target", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if responseBody := readAll(t, response); response.StatusCode != 200 {
		t.Fatalf("response = %d %q", response.StatusCode, responseBody)
	}
	if recovery == nil || recovery.AttemptID != attemptID || recovery.TerraformStateSerial != 42 ||
		recovery.PlanObjectGeneration != "7" || recovery.TerraformStateObjectSha256 != stateSHA {
		t.Fatalf("recovery = %+v", recovery)
	}
	if lease.expected == nil || lease.expected.Generation != "3" || lease.expected.RequestDigest != digest {
		t.Fatalf("expected lease = %+v", lease.expected)
	}
	canonical := `{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit +
		`","completedFenceRecovery":{"attemptId":"` + attemptID + `","fenceCommit":"` + config.ImageCommit +
		`","gceOperation":"operation-1","terraformStateSerial":42,"planObjectGeneration":"7","terraformStateObjectGeneration":"8","terraformStateObjectSha256":"` + stateSHA +
		`"},"expectedLease":{"generation":"3","operationId":"op-12345678","requestDigest":"` + digest +
		`"},"confirmation":"SUPERSEDE_TARGET"}`
	if lease.requestJSON != canonical {
		t.Fatalf("digest input = %s", lease.requestJSON)
	}

	recoveryWithoutLease := `{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit +
		`","completedFenceRecovery":{"attemptId":"` + attemptID + `","fenceCommit":"` + config.ImageCommit +
		`","gceOperation":"operation-1","terraformStateSerial":42,"planObjectGeneration":"7","terraformStateObjectGeneration":"8","terraformStateObjectSha256":"` + stateSHA +
		`"},"confirmation":"SUPERSEDE_TARGET"}`
	response, err = http.Post(server.URL+"/v1/supersede-target", "application/json", strings.NewReader(recoveryWithoutLease))
	if err != nil {
		t.Fatal(err)
	}
	if responseBody := readAll(t, response); response.StatusCode != 400 || responseBody != `{"error":"invalid_request"}` {
		t.Fatalf("recovery without lease = %d %q", response.StatusCode, responseBody)
	}

	lease.acquireErr = ErrMutationLeaseConflict
	response, err = http.Post(server.URL+"/v1/supersede-target", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if responseBody := readAll(t, response); response.StatusCode != 409 || responseBody != `{"error":"mutation_lease_conflict"}` {
		t.Fatalf("conflict = %d %q", response.StatusCode, responseBody)
	}
}

func TestOperationFailureIs500(t *testing.T) {
	config := testConfig()
	server := httptest.NewServer(NewAppWithDependencies(config, &AppDependencies{
		Lease: &fakeLease{},
		FenceSource: func(Config, []string) error {
			return errors.New("boom")
		},
	}))
	defer server.Close()

	body := `{"v":1,"operationId":"op-12345678","fenceCommit":"` + config.ImageCommit + `","targetCellIds":["cell-a"],"confirmation":"FENCE_SOURCE"}`
	response := post(t, server.URL, body)
	if responseBody := readAll(t, response); response.StatusCode != 500 || responseBody != `{"error":"broker_operation_failed"}` {
		t.Fatalf("failure = %d %q", response.StatusCode, responseBody)
	}
}
