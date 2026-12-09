package main

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Config is the fence broker configuration.
type Config struct {
	Port                      int
	Project                   string
	StateBucket               string
	LeaseObject               string
	DirectorOrigin            string
	AdminAudience             string
	RequesterServiceAccount   string
	RuntimeServiceAccount     string
	SourceCellID              string
	FailedTargetCellID        string
	ReplacementTargetCellID   string
	ImageCommit               string
	TerraformDir              string
	UnobservedConnectionBound int
	ConnectionCeiling         int
}

var (
	projectPattern     = regexp.MustCompile(`^[a-z][a-z0-9-]{4,29}$`)
	cellIDPattern      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,127}$`)
	commitPattern      = regexp.MustCompile(`^[a-f0-9]{40}$`)
	serviceAccountMail = regexp.MustCompile(`^[A-Za-z0-9_'+\-]+(\.[A-Za-z0-9_'+\-]+)*@([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}$`)
)

func envLookup(lookup func(string) (string, bool), name string) (string, bool) {
	if lookup == nil {
		return "", false
	}
	return lookup(name)
}

func coerceInt(raw string) (float64, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, true
	}
	value, err := strconv.ParseFloat(trimmed, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

func requiredString(lookup func(string) (string, bool), name string) (string, error) {
	value, ok := envLookup(lookup, name)
	if !ok {
		return "", fmt.Errorf("%s is required", name)
	}
	return value, nil
}

// LoadConfig reads and validates the broker configuration.
func LoadConfig(lookup func(string) (string, bool)) (Config, error) {
	port := 8080
	if raw, ok := envLookup(lookup, "PORT"); ok {
		value, valid := coerceInt(raw)
		if !valid || value != float64(int(value)) || value < 1 || value > 65535 {
			return Config{}, errors.New("PORT must be a positive integer up to 65535")
		}
		port = int(value)
	}
	project, err := requiredString(lookup, "ORCA_RELAY_FENCE_PROJECT")
	if err != nil {
		return Config{}, err
	}
	if !projectPattern.MatchString(project) {
		return Config{}, errors.New("ORCA_RELAY_FENCE_PROJECT is invalid")
	}
	stateBucket, err := requiredString(lookup, "ORCA_RELAY_FENCE_STATE_BUCKET")
	if err != nil {
		return Config{}, err
	}
	if len(stateBucket) < 3 || len(stateBucket) > 222 {
		return Config{}, errors.New("ORCA_RELAY_FENCE_STATE_BUCKET is invalid")
	}
	leaseObject, err := requiredString(lookup, "ORCA_RELAY_FENCE_LEASE_OBJECT")
	if err != nil {
		return Config{}, err
	}
	if len(leaseObject) < 1 || len(leaseObject) > 512 {
		return Config{}, errors.New("ORCA_RELAY_FENCE_LEASE_OBJECT is invalid")
	}
	directorOrigin, err := requiredString(lookup, "ORCA_RELAY_FENCE_DIRECTOR_ORIGIN")
	if err != nil {
		return Config{}, err
	}
	directorURL, err := url.Parse(directorOrigin)
	if err != nil || directorURL.Scheme == "" || directorURL.Host == "" {
		return Config{}, errors.New("ORCA_RELAY_FENCE_DIRECTOR_ORIGIN is invalid")
	}
	adminAudience, err := requiredString(lookup, "ORCA_RELAY_FENCE_ADMIN_AUDIENCE")
	if err != nil {
		return Config{}, err
	}
	audienceURL, err := url.Parse(adminAudience)
	if err != nil || audienceURL.Scheme == "" || audienceURL.Host == "" {
		return Config{}, errors.New("ORCA_RELAY_FENCE_ADMIN_AUDIENCE is invalid")
	}
	requester, err := requiredString(lookup, "ORCA_RELAY_FENCE_REQUESTER_SERVICE_ACCOUNT")
	if err != nil {
		return Config{}, err
	}
	if !serviceAccountMail.MatchString(requester) {
		return Config{}, errors.New("ORCA_RELAY_FENCE_REQUESTER_SERVICE_ACCOUNT is invalid")
	}
	runtimeServiceAccount, err := requiredString(lookup, "ORCA_RELAY_FENCE_RUNTIME_SERVICE_ACCOUNT")
	if err != nil {
		return Config{}, err
	}
	if !serviceAccountMail.MatchString(runtimeServiceAccount) {
		return Config{}, errors.New("ORCA_RELAY_FENCE_RUNTIME_SERVICE_ACCOUNT is invalid")
	}
	sourceCell, err := requiredString(lookup, "ORCA_RELAY_FENCE_SOURCE_CELL_ID")
	if err != nil {
		return Config{}, err
	}
	if !cellIDPattern.MatchString(sourceCell) {
		return Config{}, errors.New("ORCA_RELAY_FENCE_SOURCE_CELL_ID is invalid")
	}
	failedTarget, err := requiredString(lookup, "ORCA_RELAY_FENCE_FAILED_TARGET_CELL_ID")
	if err != nil {
		return Config{}, err
	}
	if !cellIDPattern.MatchString(failedTarget) {
		return Config{}, errors.New("ORCA_RELAY_FENCE_FAILED_TARGET_CELL_ID is invalid")
	}
	replacementTarget, err := requiredString(lookup, "ORCA_RELAY_FENCE_REPLACEMENT_TARGET_CELL_ID")
	if err != nil {
		return Config{}, err
	}
	if !cellIDPattern.MatchString(replacementTarget) {
		return Config{}, errors.New("ORCA_RELAY_FENCE_REPLACEMENT_TARGET_CELL_ID is invalid")
	}
	imageCommit, err := requiredString(lookup, "ORCA_RELAY_FENCE_IMAGE_COMMIT")
	if err != nil {
		return Config{}, err
	}
	if !commitPattern.MatchString(imageCommit) {
		return Config{}, errors.New("ORCA_RELAY_FENCE_IMAGE_COMMIT is invalid")
	}
	terraformDir := "infra/terraform"
	if raw, ok := envLookup(lookup, "ORCA_RELAY_FENCE_TERRAFORM_DIR"); ok {
		terraformDir = raw
	}
	if len(terraformDir) < 1 {
		return Config{}, errors.New("ORCA_RELAY_FENCE_TERRAFORM_DIR is invalid")
	}
	unobservedRaw, err := requiredString(lookup, "ORCA_RELAY_FENCE_UNOBSERVED_CONNECTION_BOUND")
	if err != nil {
		return Config{}, err
	}
	unobserved, valid := coerceInt(unobservedRaw)
	if !valid || unobserved != float64(int(unobserved)) || unobserved < 0 || unobserved > 499 {
		return Config{}, errors.New("ORCA_RELAY_FENCE_UNOBSERVED_CONNECTION_BOUND is invalid")
	}
	ceiling := 600
	if raw, ok := envLookup(lookup, "ORCA_RELAY_FENCE_CONNECTION_CEILING"); ok {
		value, valid := coerceInt(raw)
		if !valid || value != float64(int(value)) || value < 1 || value > 600 {
			return Config{}, errors.New("ORCA_RELAY_FENCE_CONNECTION_CEILING is invalid")
		}
		ceiling = int(value)
	}
	if canonicalOrigin(directorURL) != directorOrigin ||
		canonicalOrigin(audienceURL) != canonicalOrigin(directorURL) ||
		audienceURL.Path != "/v1/admin/drain" ||
		audienceURL.RawQuery != "" || audienceURL.Fragment != "" || audienceURL.RawFragment != "" {
		return Config{}, errors.New("broker director and admin audience must use the canonical drain origin")
	}
	cells := map[string]struct{}{sourceCell: {}, failedTarget: {}, replacementTarget: {}}
	if len(cells) != 3 {
		return Config{}, errors.New("broker cells must be distinct")
	}
	return Config{
		Port:                      port,
		Project:                   project,
		StateBucket:               stateBucket,
		LeaseObject:               leaseObject,
		DirectorOrigin:            directorOrigin,
		AdminAudience:             adminAudience,
		RequesterServiceAccount:   requester,
		RuntimeServiceAccount:     runtimeServiceAccount,
		SourceCellID:              sourceCell,
		FailedTargetCellID:        failedTarget,
		ReplacementTargetCellID:   replacementTarget,
		ImageCommit:               imageCommit,
		TerraformDir:              terraformDir,
		UnobservedConnectionBound: int(unobserved),
		ConnectionCeiling:         ceiling,
	}, nil
}

// canonicalOrigin mirrors new URL(value).origin for http(s) URLs.
func canonicalOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "null"
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}
