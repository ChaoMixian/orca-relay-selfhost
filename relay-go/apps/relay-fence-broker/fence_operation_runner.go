package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const maxOutputBytes = 10 * 1024 * 1024

// CompletedFenceRecovery describes a fence attempt that already ran.
type CompletedFenceRecovery struct {
	AttemptID                      string `json:"attemptId"`
	FenceCommit                    string `json:"fenceCommit"`
	GCEOperation                   string `json:"gceOperation"`
	TerraformStateSerial           int64  `json:"terraformStateSerial"`
	PlanObjectGeneration           string `json:"planObjectGeneration"`
	TerraformStateObjectGeneration string `json:"terraformStateObjectGeneration"`
	TerraformStateObjectSha256     string `json:"terraformStateObjectSha256"`
}

// FenceOperationRunner runs the deploy script for a fence operation.
type FenceOperationRunner struct {
	Metadata *MetadataClient
	Runner   func(file string, args []string, environment []string, captureStdout bool) ([]byte, error)
}

func defaultRunner() *FenceOperationRunner {
	return &FenceOperationRunner{}
}

func (r *FenceOperationRunner) metadata() *MetadataClient {
	if r.Metadata != nil {
		return r.Metadata
	}
	return defaultMetadata
}

func (r *FenceOperationRunner) run(file string, args []string, environment []string, captureStdout bool) ([]byte, error) {
	if r.Runner != nil {
		return r.Runner(file, args, environment, captureStdout)
	}
	return runProcess(file, args, environment, captureStdout)
}

func limitedBuffer(limit int) *limitedWriteBuffer {
	return &limitedWriteBuffer{limit: limit}
}

type limitedWriteBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (b *limitedWriteBuffer) Write(data []byte) (int, error) {
	if b.buffer.Len()+len(data) > b.limit {
		return 0, errors.New("maxBuffer length exceeded")
	}
	return b.buffer.Write(data)
}

func (b *limitedWriteBuffer) Bytes() []byte { return b.buffer.Bytes() }

func runProcess(file string, args []string, environment []string, captureStdout bool) ([]byte, error) {
	command := exec.Command(file, args...)
	if environment != nil {
		command.Env = environment
	}
	stdout := limitedBuffer(maxOutputBytes)
	stderr := limitedBuffer(maxOutputBytes)
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		return nil, err
	}
	return stdout.Bytes(), nil
}

// fenceChildEnvironment is the environment for the deploy script child.
func fenceChildEnvironment(config Config, readToken, mutationToken string, environment []string) []string {
	values := map[string]string{}
	order := make([]string, 0, len(environment)+4)
	for _, entry := range environment {
		name, value, found := strings.Cut(entry, "=")
		if !found {
			continue
		}
		if _, seen := values[name]; !seen {
			order = append(order, name)
		}
		values[name] = value
	}
	set := func(name, value string) {
		if _, seen := values[name]; !seen {
			order = append(order, name)
		}
		values[name] = value
	}
	set("IAC_TOOL", "terraform")
	set("ORCA_RELAY_ADMIN_ID_TOKEN", readToken)
	set("ORCA_RELAY_FENCE_MUTATION_ID_TOKEN", mutationToken)
	set("ORCA_RELAY_FENCE_IMAGE_COMMIT", config.ImageCommit)
	out := make([]string, 0, len(order))
	for _, name := range order {
		out = append(out, name+"="+values[name])
	}
	return out
}

func relayFenceArguments(config Config, topologyFile string, targetCellIDs []string) []string {
	sortedTargets := append([]string(nil), targetCellIDs...)
	sort.Strings(sortedTargets)
	return []string{
		"dev/scripts/deploy-relay-gce-multi-target.mjs",
		"--project", config.Project,
		"--director-origin", config.DirectorOrigin,
		"--admin-audience", config.AdminAudience,
		"--topology-file", topologyFile,
		"--source-cell-id", config.SourceCellID,
		"--target-cell-ids", strings.Join(sortedTargets, ","),
		"--unobserved-connection-bound", strconv.Itoa(config.UnobservedConnectionBound),
		"--runtime-service-account", config.RuntimeServiceAccount,
		"--environment", "production",
		"--fence-commit", config.ImageCommit,
		"--terraform-dir", config.TerraformDir,
		"--terraform-var-file", "environments/production.tfvars",
		"--connection-ceiling", strconv.Itoa(config.ConnectionCeiling),
		"--minimum-lease-remaining-ms", "600000",
	}
}

// SourceFenceArguments builds the deploy script arguments for fencing the source.
func SourceFenceArguments(config Config, topologyFile string, targetCellIDs []string) []string {
	args := relayFenceArguments(config, topologyFile, targetCellIDs)
	return append(args, "--mode", "fence-source")
}

func (r *FenceOperationRunner) runRelayFenceCommand(config Config, argumentsForTopology func(topologyFile, brokerServiceAccount string) []string) error {
	directory, err := os.MkdirTemp("", "orca-relay-fence-operation-")
	if err != nil {
		return err
	}
	topologyFile := filepath.Join(directory, "topology.json")
	defer os.RemoveAll(directory)

	if _, err := r.run("terraform", []string{
		"-chdir=" + config.TerraformDir,
		"init",
		"-input=false",
		"-backend-config=backend/production.hcl",
	}, nil, false); err != nil {
		return err
	}
	topology, err := r.run("terraform", []string{
		"-chdir=" + config.TerraformDir,
		"output",
		"-json",
		"relay_gce_cell_deployments",
	}, nil, true)
	if err != nil {
		return err
	}
	if err := os.WriteFile(topologyFile, topology, 0o600); err != nil {
		return err
	}
	brokerToken, err := r.metadata().IdentityToken(config.AdminAudience)
	if err != nil {
		return err
	}
	brokerServiceAccount, err := r.metadata().ServiceAccountEmail()
	if err != nil {
		return err
	}
	environment := fenceChildEnvironment(config, brokerToken, brokerToken, os.Environ())
	_, err = r.run("node", argumentsForTopology(topologyFile, brokerServiceAccount), environment, false)
	return err
}

// RunSourceFence fences the source cell.
func (r *FenceOperationRunner) RunSourceFence(config Config, targetCellIDs []string) error {
	return r.runRelayFenceCommand(config, func(topologyFile string, _ string) []string {
		return SourceFenceArguments(config, topologyFile, targetCellIDs)
	})
}

// RunTargetSupersession supersedes the failed target.
func (r *FenceOperationRunner) RunTargetSupersession(config Config, recovery *CompletedFenceRecovery) error {
	return r.runRelayFenceCommand(config, func(topologyFile, brokerServiceAccount string) []string {
		targets := []string{config.FailedTargetCellID, config.ReplacementTargetCellID}
		args := relayFenceArguments(config, topologyFile, targets)
		args = append(args,
			"--failed-target-cell-id", config.FailedTargetCellID,
			"--replacement-target-cell-id", config.ReplacementTargetCellID,
			"--mode", "supersede-target",
		)
		if recovery != nil {
			args = append(args,
				"--completed-fence-attempt-id", recovery.AttemptID,
				"--completed-fence-commit", recovery.FenceCommit,
				"--completed-fence-operation", recovery.GCEOperation,
				"--completed-fence-state-serial", strconv.FormatInt(recovery.TerraformStateSerial, 10),
				"--completed-fence-plan-generation", recovery.PlanObjectGeneration,
				"--completed-fence-state-generation", recovery.TerraformStateObjectGeneration,
				"--completed-fence-state-sha256", recovery.TerraformStateObjectSha256,
				"--fence-broker-service-account", brokerServiceAccount,
			)
		}
		return args
	})
}
