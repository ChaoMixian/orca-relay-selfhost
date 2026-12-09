package main

import (
	"strings"
	"testing"
)

func lookupEnv(values map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, ok := values[name]
		return value, ok
	}
}

func validEnv() map[string]string {
	return map[string]string{
		"ORCA_RELAY_FENCE_PROJECT":                     "relay-prod",
		"ORCA_RELAY_FENCE_STATE_BUCKET":                "bucket",
		"ORCA_RELAY_FENCE_LEASE_OBJECT":                "lease",
		"ORCA_RELAY_FENCE_DIRECTOR_ORIGIN":             "https://relay.example",
		"ORCA_RELAY_FENCE_ADMIN_AUDIENCE":              "https://relay.example/v1/admin/drain",
		"ORCA_RELAY_FENCE_REQUESTER_SERVICE_ACCOUNT":   "requester@project.iam.gserviceaccount.com",
		"ORCA_RELAY_FENCE_RUNTIME_SERVICE_ACCOUNT":     "runtime@project.iam.gserviceaccount.com",
		"ORCA_RELAY_FENCE_SOURCE_CELL_ID":              "source-cell",
		"ORCA_RELAY_FENCE_FAILED_TARGET_CELL_ID":       "failed-cell",
		"ORCA_RELAY_FENCE_REPLACEMENT_TARGET_CELL_ID":  "replacement-cell",
		"ORCA_RELAY_FENCE_IMAGE_COMMIT":                strings.Repeat("a", 40),
		"ORCA_RELAY_FENCE_UNOBSERVED_CONNECTION_BOUND": "10",
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	config, err := LoadConfig(lookupEnv(validEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if config.Port != 8080 || config.TerraformDir != "infra/terraform" || config.ConnectionCeiling != 600 {
		t.Fatalf("defaults = %+v", config)
	}
	if config.Project != "relay-prod" || config.UnobservedConnectionBound != 10 {
		t.Fatalf("config = %+v", config)
	}
}

func TestLoadConfigOverrides(t *testing.T) {
	env := validEnv()
	env["PORT"] = "9000"
	env["ORCA_RELAY_FENCE_TERRAFORM_DIR"] = "custom/tf"
	env["ORCA_RELAY_FENCE_CONNECTION_CEILING"] = "499"
	config, err := LoadConfig(lookupEnv(env))
	if err != nil {
		t.Fatal(err)
	}
	if config.Port != 9000 || config.TerraformDir != "custom/tf" || config.ConnectionCeiling != 499 {
		t.Fatalf("config = %+v", config)
	}
}

func TestLoadConfigRejections(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]string)
	}{
		{"port", func(env map[string]string) { env["PORT"] = "0" }},
		{"port fraction", func(env map[string]string) { env["PORT"] = "1.5" }},
		{"project", func(env map[string]string) { env["ORCA_RELAY_FENCE_PROJECT"] = "Bad" }},
		{"bucket", func(env map[string]string) { env["ORCA_RELAY_FENCE_STATE_BUCKET"] = "ab" }},
		{"lease object", func(env map[string]string) { env["ORCA_RELAY_FENCE_LEASE_OBJECT"] = "" }},
		{"email", func(env map[string]string) { env["ORCA_RELAY_FENCE_REQUESTER_SERVICE_ACCOUNT"] = "not-an-email" }},
		{"cell", func(env map[string]string) { env["ORCA_RELAY_FENCE_SOURCE_CELL_ID"] = "Source" }},
		{"duplicate cells", func(env map[string]string) { env["ORCA_RELAY_FENCE_FAILED_TARGET_CELL_ID"] = "source-cell" }},
		{"commit", func(env map[string]string) { env["ORCA_RELAY_FENCE_IMAGE_COMMIT"] = "abc" }},
		{"director path", func(env map[string]string) { env["ORCA_RELAY_FENCE_DIRECTOR_ORIGIN"] = "https://relay.example/" }},
		{"audience path", func(env map[string]string) { env["ORCA_RELAY_FENCE_ADMIN_AUDIENCE"] = "https://relay.example/v1/other" }},
		{"audience origin", func(env map[string]string) {
			env["ORCA_RELAY_FENCE_ADMIN_AUDIENCE"] = "https://other.example/v1/admin/drain"
		}},
		{"audience query", func(env map[string]string) {
			env["ORCA_RELAY_FENCE_ADMIN_AUDIENCE"] = "https://relay.example/v1/admin/drain?x=1"
		}},
		{"unobserved", func(env map[string]string) { env["ORCA_RELAY_FENCE_UNOBSERVED_CONNECTION_BOUND"] = "500" }},
		{"ceiling", func(env map[string]string) { env["ORCA_RELAY_FENCE_CONNECTION_CEILING"] = "601" }},
		{"missing", func(env map[string]string) { delete(env, "ORCA_RELAY_FENCE_PROJECT") }},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			env := validEnv()
			testCase.mutate(env)
			if _, err := LoadConfig(lookupEnv(env)); err == nil {
				t.Fatal("configuration accepted")
			}
		})
	}
}
