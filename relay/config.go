package main

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	ListenAddr           string
	PublicURL            string
	CellURL              string
	AuthIssuer           string
	AuthAudience         string
	JWKSURL              string
	AssignmentSigningKey string
	Role                 string
	CellID               string
	Region               string
	DataDir              string
	// LeaseExpiresAt is how long an assignment is reported valid to clients.
	AssignmentLeaseTTL string
}

func canonicalHTTPSOrigin(value, name string) (string, error) {
	u, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	if u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("%s must be a canonical https origin (got %q)", name, value)
	}
	origin := u.Scheme + "://" + u.Host
	if origin != value {
		return "", fmt.Errorf("%s must be a canonical origin without a trailing slash (got %q)", name, value)
	}
	return origin, nil
}

func loadConfig() (*Config, error) {
	cfg := &Config{
		ListenAddr:           envOr("ORCA_RELAY_LISTEN_ADDR", "127.0.0.1:8780"),
		AuthAudience:         envOr("ORCA_RELAY_AUTH_AUDIENCE", "orca-relay"),
		Role:                 envOr("ORCA_RELAY_ROLE", "combined"),
		CellID:               envOr("ORCA_RELAY_CELL_ID", "combined"),
		Region:               envOr("ORCA_RELAY_REGION", "us-central1"),
		DataDir:              envOr("ORCA_RELAY_DATA_DIR", "./data/relay"),
		AssignmentSigningKey: os.Getenv("ORCA_RELAY_ASSIGNMENT_SIGNING_KEY"),
	}
	var err error
	if cfg.PublicURL, err = canonicalHTTPSOrigin(os.Getenv("ORCA_RELAY_PUBLIC_URL"), "ORCA_RELAY_PUBLIC_URL"); err != nil {
		return nil, err
	}
	if cfg.CellURL, err = canonicalHTTPSOrigin(os.Getenv("ORCA_RELAY_CELL_URL"), "ORCA_RELAY_CELL_URL"); err != nil {
		return nil, err
	}
	if cfg.AuthIssuer, err = canonicalHTTPSOrigin(os.Getenv("ORCA_RELAY_AUTH_ISSUER"), "ORCA_RELAY_AUTH_ISSUER"); err != nil {
		return nil, err
	}
	if cfg.JWKSURL = strings.TrimSpace(os.Getenv("ORCA_RELAY_JWKS_URL")); cfg.JWKSURL == "" {
		return nil, fmt.Errorf("ORCA_RELAY_JWKS_URL is required")
	}
	if _, err := url.Parse(cfg.JWKSURL); err != nil {
		return nil, fmt.Errorf("ORCA_RELAY_JWKS_URL: %w", err)
	}
	if len(cfg.AssignmentSigningKey) < 32 {
		return nil, fmt.Errorf("ORCA_RELAY_ASSIGNMENT_SIGNING_KEY must be at least 32 characters")
	}
	if cfg.Role != "combined" && cfg.Role != "cell" && cfg.Role != "director" {
		return nil, fmt.Errorf("ORCA_RELAY_ROLE must be combined, cell or director")
	}
	if cfg.Role == "director" {
		return nil, fmt.Errorf("this single-binary relay implements the combined role only; use ORCA_RELAY_ROLE=combined")
	}
	if cfg.Region != "us-central1" && cfg.Region != "asia-east2" {
		return nil, fmt.Errorf("ORCA_RELAY_REGION must be us-central1 or asia-east2")
	}
	if v := os.Getenv("PORT"); v != "" {
		if _, err := strconv.Atoi(v); err != nil {
			return nil, fmt.Errorf("PORT must be a number")
		}
		cfg.ListenAddr = "127.0.0.1:" + v
	}
	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
