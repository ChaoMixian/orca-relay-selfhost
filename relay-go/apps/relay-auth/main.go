package main

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

var emailEnvRe = regexp.MustCompile(`^[^\s@]+@([^\s@.]+\.)+[A-Za-z]{2,}$`)

func boolEnv(value string, name string) (bool, error) {
	switch value {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("%s must be true or false", name)
}

func splitList(value string) []string {
	var result []string
	for _, item := range strings.Split(value, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		if item != "" {
			result = append(result, item)
		}
	}
	return result
}

func parseEnv() (Config, int, error) {
	env := func(key string) (string, bool) { return os.LookupEnv(key) }
	port := 8080
	if raw, ok := env("PORT"); ok {
		parsed, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil || parsed != math.Trunc(parsed) || parsed < 1 || parsed > 65535 {
			return Config{}, 0, errors.New("PORT must be a positive integer up to 65535")
		}
		port = int(parsed)
	}
	issuer, ok := env("ORCA_AUTH_ISSUER")
	if !ok {
		return Config{}, 0, errors.New("ORCA_AUTH_ISSUER is required")
	}
	issuerURL, err := url.Parse(issuer)
	if err != nil || !issuerURL.IsAbs() || issuerURL.Host == "" {
		return Config{}, 0, errors.New("ORCA_AUTH_ISSUER must be a URL")
	}

	clientID := "orca-desktop"
	if raw, ok := env("ORCA_AUTH_CLIENT_ID"); ok {
		clientID = raw
	}
	if n := jsLen(clientID); n < 1 || n > 2048 {
		return Config{}, 0, errors.New("ORCA_AUTH_CLIENT_ID must be 1-2048 characters")
	}

	secret := ""
	if raw, ok := env("ORCA_AUTH_ADMIN_SECRET"); ok {
		if jsLen(raw) < 32 {
			return Config{}, 0, errors.New("ORCA_AUTH_ADMIN_SECRET must be at least 32 characters")
		}
		secret = raw
	}
	email := ""
	if raw, ok := env("ORCA_AUTH_EMAIL"); ok {
		if !emailEnvRe.MatchString(raw) {
			return Config{}, 0, errors.New("ORCA_AUTH_EMAIL must be an email")
		}
		email = raw
	}

	upstreamIssuer := ""
	upstreamIssuerSet := false
	if raw, ok := env("ORCA_AUTH_UPSTREAM_ISSUER"); ok {
		upstreamIssuer = raw
		upstreamIssuerSet = true
	}
	upstreamClientID := ""
	if raw, ok := env("ORCA_AUTH_UPSTREAM_CLIENT_ID"); ok {
		if raw == "" {
			return Config{}, 0, errors.New("ORCA_AUTH_UPSTREAM_CLIENT_ID must not be empty")
		}
		upstreamClientID = raw
	}
	tokenEndpointAuthMethod := ""
	if raw, ok := env("ORCA_AUTH_UPSTREAM_TOKEN_ENDPOINT_AUTH_METHOD"); ok {
		if raw != "client_secret_basic" && raw != "client_secret_post" {
			return Config{}, 0, errors.New("ORCA_AUTH_UPSTREAM_TOKEN_ENDPOINT_AUTH_METHOD must be client_secret_basic or client_secret_post")
		}
		tokenEndpointAuthMethod = raw
	}
	upstreamClientSecret := ""
	if raw, ok := env("ORCA_AUTH_UPSTREAM_CLIENT_SECRET"); ok {
		if raw == "" {
			return Config{}, 0, errors.New("ORCA_AUTH_UPSTREAM_CLIENT_SECRET must not be empty")
		}
		upstreamClientSecret = raw
	}
	allowedEmails := []string{}
	if raw, ok := env("ORCA_AUTH_UPSTREAM_ALLOWED_EMAILS"); ok {
		allowedEmails = splitList(raw)
	}
	allowedDomains := []string{}
	if raw, ok := env("ORCA_AUTH_UPSTREAM_ALLOWED_DOMAINS"); ok {
		allowedDomains = splitList(raw)
	}
	flip := func(name string) (bool, error) {
		raw, ok := env(name)
		if !ok {
			return false, nil
		}
		return boolEnv(raw, name)
	}
	allowAny, err := flip("ORCA_AUTH_UPSTREAM_ALLOW_ANY")
	if err != nil {
		return Config{}, 0, err
	}
	allowCrossOrigin, err := flip("ORCA_AUTH_UPSTREAM_ALLOW_CROSS_ORIGIN")
	if err != nil {
		return Config{}, 0, err
	}
	keepSecretLogin, err := flip("ORCA_AUTH_UPSTREAM_KEEP_SECRET_LOGIN")
	if err != nil {
		return Config{}, 0, err
	}
	userID := "admin"
	if raw, ok := env("ORCA_AUTH_USER_ID"); ok {
		if jsLen(raw) < 1 {
			return Config{}, 0, errors.New("ORCA_AUTH_USER_ID must not be empty")
		}
		userID = raw
	}
	dataDir := "./data/relay-auth"
	if raw, ok := env("ORCA_AUTH_DATA_DIR"); ok {
		dataDir = raw
	}
	signingKeyFile := ""
	if raw, ok := env("ORCA_AUTH_SIGNING_KEY_FILE"); ok {
		signingKeyFile = raw
	}
	previousPublicKeyFile := ""
	if raw, ok := env("ORCA_AUTH_PREVIOUS_PUBLIC_KEY_FILE"); ok {
		previousPublicKeyFile = raw
	}
	trustProxy, err := flip("ORCA_AUTH_TRUST_PROXY")
	if err != nil {
		return Config{}, 0, err
	}

	if urlOrigin(issuerURL) != issuer || (issuerURL.Scheme != "https" && !(issuerURL.Scheme == "http" && isLoopbackHostname(issuerURL.Hostname()))) {
		return Config{}, 0, errors.New("ORCA_AUTH_ISSUER must be an HTTPS origin or loopback HTTP origin")
	}
	if upstreamIssuerSet {
		upstreamURL, err := url.Parse(upstreamIssuer)
		if err != nil || !upstreamURL.IsAbs() || upstreamURL.Host == "" {
			return Config{}, 0, errors.New("Upstream requires an HTTPS issuer without credentials, query or fragment and a client ID")
		}
		if upstreamURL.Scheme != "https" || upstreamURL.User != nil ||
			strings.Contains(upstreamIssuer, "?") || strings.Contains(upstreamIssuer, "#") ||
			upstreamClientID == "" {
			return Config{}, 0, errors.New("Upstream requires an HTTPS issuer without credentials, query or fragment and a client ID")
		}
	} else if secret == "" || email == "" {
		return Config{}, 0, errors.New("Admin secret and email are required without upstream OIDC")
	}
	if keepSecretLogin && (secret == "" || email == "") {
		return Config{}, 0, errors.New("Secret login requires admin secret and email")
	}
	signingKey := ""
	if signingKeyFile != "" {
		if runtime.GOOS != "windows" {
			info, err := os.Stat(signingKeyFile)
			if err != nil {
				return Config{}, 0, err
			}
			if info.Mode().Perm()&0o077 != 0 {
				return Config{}, 0, errors.New("ORCA_AUTH_SIGNING_KEY_FILE must not be group/world accessible")
			}
		}
		data, err := os.ReadFile(signingKeyFile)
		if err != nil {
			return Config{}, 0, err
		}
		signingKey = string(data)
	}
	previousPublicKey := ""
	if previousPublicKeyFile != "" {
		data, err := os.ReadFile(previousPublicKeyFile)
		if err != nil {
			return Config{}, 0, err
		}
		previousPublicKey = string(data)
	}

	var upstream *UpstreamConfig
	if upstreamIssuer != "" && upstreamClientID != "" {
		upstream = &UpstreamConfig{
			Issuer:                  upstreamIssuer,
			ClientID:                upstreamClientID,
			ClientSecret:            upstreamClientSecret,
			TokenEndpointAuthMethod: tokenEndpointAuthMethod,
			AllowedEmails:           allowedEmails,
			AllowedDomains:          allowedDomains,
			KeepSecretLogin:         keepSecretLogin,
			AllowAny:                allowAny,
			AllowCrossOrigin:        allowCrossOrigin,
		}
	}
	return Config{
		Issuer:            issuer,
		ClientID:          clientID,
		Secret:            secret,
		Email:             email,
		UserID:            userID,
		Upstream:          upstream,
		DataDir:           dataDir,
		SigningKey:        signingKey,
		PreviousPublicKey: previousPublicKey,
		TrustProxy:        trustProxy,
	}, port, nil
}

func main() {
	syscall.Umask(0o077)
	cfg, port, err := parseEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	service, err := CreateService(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	server := &http.Server{
		Addr:    ":" + strconv.Itoa(port),
		Handler: service.Handler(),
	}
	if err := server.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		service.Close()
		os.Exit(1)
	}
}
