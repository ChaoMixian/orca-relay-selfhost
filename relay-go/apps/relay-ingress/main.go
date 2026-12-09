package main

// Ingress proxy process: config from the environment, files for the secret
// and certificate.
//
//	INGRESS_NAME (metric label, e.g. cn), INGRESS_ORIGIN (https://cn.relay.<zone>),
//	UPSTREAM_URL (the edge Worker's https origin), INGRESS_SECRET_FILE (shared with
//	the edge's INGRESS_SECRETS), TLS_CERT_FILE / TLS_KEY_FILE, PORT (443), HOST (::),
//	HEALTH_PORT (8081, GET /healthz, /stats), HEALTH_HOST (127.0.0.1),
//	IDLE_TIMEOUT_MS (300000, must exceed 120000), DRAIN_DELAY_MS (10000),
//	DRAIN_MS (30000), UPSTREAM_CA_FILE (local tests only: replaces the system trust
//	store).
//
// SIGTERM/SIGINT: drain (health 503, stop accepting, cut what is left after
// DRAIN_MS). SIGHUP: reload the certificate files (run by the certificate
// renewal hook).

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func requiredEnv(name string) (string, error) {
	value := os.Getenv(name)
	if value == "" {
		return "", fmt.Errorf("relay_ingress_config_%s", strings.ToLower(name))
	}
	return value, nil
}

func intEnv(name string, fallback int) (int, error) {
	raw, ok := os.LookupEnv(name)
	if !ok {
		return fallback, nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = "0"
	}
	value, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value != math.Trunc(value) || value > 9007199254740991 || value < 0 {
		return 0, fmt.Errorf("relay_ingress_config_%s", strings.ToLower(name))
	}
	return int(value), nil
}

type fileTLS struct {
	key  []byte
	cert []byte
}

func readTLS() (fileTLS, error) {
	keyFile, err := requiredEnv("TLS_KEY_FILE")
	if err != nil {
		return fileTLS{}, err
	}
	certFile, err := requiredEnv("TLS_CERT_FILE")
	if err != nil {
		return fileTLS{}, err
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return fileTLS{}, err
	}
	cert, err := os.ReadFile(certFile)
	if err != nil {
		return fileTLS{}, err
	}
	return fileTLS{key: key, cert: cert}, nil
}

func loadIngressConfig() (IngressConfig, int, int, string, string, error) {
	name, err := requiredEnv("INGRESS_NAME")
	if err != nil {
		return IngressConfig{}, 0, 0, "", "", err
	}
	originRaw, err := requiredEnv("INGRESS_ORIGIN")
	if err != nil {
		return IngressConfig{}, 0, 0, "", "", err
	}
	originURL, err := url.Parse(originRaw)
	if err != nil || originURL.Scheme == "" || originURL.Host == "" {
		return IngressConfig{}, 0, 0, "", "", errors.New("relay_ingress_config_ingress_origin")
	}
	upstreamRaw, err := requiredEnv("UPSTREAM_URL")
	if err != nil {
		return IngressConfig{}, 0, 0, "", "", err
	}
	upstream, err := url.Parse(upstreamRaw)
	if err != nil || upstream.Scheme == "" || upstream.Host == "" {
		return IngressConfig{}, 0, 0, "", "", errors.New("relay_ingress_config_upstream_url")
	}
	secretFile, err := requiredEnv("INGRESS_SECRET_FILE")
	if err != nil {
		return IngressConfig{}, 0, 0, "", "", err
	}
	secretBytes, err := os.ReadFile(secretFile)
	if err != nil {
		return IngressConfig{}, 0, 0, "", "", err
	}
	secret := strings.TrimSpace(string(secretBytes))
	if len(secret) < 32 {
		return IngressConfig{}, 0, 0, "", "", errors.New("relay_ingress_config_secret")
	}
	if upstream.Scheme != "https" {
		return IngressConfig{}, 0, 0, "", "", errors.New("relay_ingress_config_upstream_url")
	}
	idleTimeout, err := intEnv("IDLE_TIMEOUT_MS", 300_000)
	if err != nil {
		return IngressConfig{}, 0, 0, "", "", err
	}
	// Edge control pings arrive every 30 s, phones may idle longer; 120 s is
	// the floor.
	if idleTimeout <= 120_000 {
		return IngressConfig{}, 0, 0, "", "", errors.New("relay_ingress_config_idle_timeout_ms")
	}
	drainDelay, err := intEnv("DRAIN_DELAY_MS", 10_000)
	if err != nil {
		return IngressConfig{}, 0, 0, "", "", err
	}
	drainMs, err := intEnv("DRAIN_MS", 30_000)
	if err != nil {
		return IngressConfig{}, 0, 0, "", "", err
	}
	tlsFiles, err := readTLS()
	if err != nil {
		return IngressConfig{}, 0, 0, "", "", err
	}
	var upstreamCA []byte
	if caFile := os.Getenv("UPSTREAM_CA_FILE"); caFile != "" {
		upstreamCA, err = os.ReadFile(caFile)
		if err != nil {
			return IngressConfig{}, 0, 0, "", "", err
		}
	}
	port, err := intEnv("PORT", 443)
	if err != nil {
		return IngressConfig{}, 0, 0, "", "", err
	}
	healthPort, err := intEnv("HEALTH_PORT", 8081)
	if err != nil {
		return IngressConfig{}, 0, 0, "", "", err
	}
	host := os.Getenv("HOST")
	if host == "" {
		host = "::"
	}
	healthHost := os.Getenv("HEALTH_HOST")
	if healthHost == "" {
		healthHost = "127.0.0.1"
	}
	return IngressConfig{
		Name:          name,
		PublicOrigin:  canonicalOrigin(originURL),
		Upstream:      upstream,
		Secret:        secret,
		UpstreamCA:    upstreamCA,
		TLSKey:        tlsFiles.key,
		TLSCert:       tlsFiles.cert,
		IdleTimeoutMs: idleTimeout,
		DrainDelayMs:  drainDelay,
		DrainMs:       drainMs,
	}, port, healthPort, host, healthHost, nil
}

// canonicalOrigin mirrors new URL(value).origin: lowercased host, default port
// dropped.
func canonicalOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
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

func main() {
	config, port, healthPort, host, healthHost, err := loadIngressConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	proxy, err := NewIngressProxy(config)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	httpsListener, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	go func() {
		if err := proxy.ServeTLS(httpsListener); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}()
	proxy.log(map[string]any{"event": "listening", "port": port, "name": config.Name})

	healthListener, err := net.Listen("tcp", net.JoinHostPort(healthHost, strconv.Itoa(healthPort)))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	go func() {
		if err := proxy.ServeHealth(healthListener); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}()

	statsTimer := time.NewTicker(60 * time.Second)
	go func() {
		for range statsTimer.C {
			stats := proxy.Stats()
			proxy.log(map[string]any{
				"event":          "stats",
				"tunnels":        stats.Tunnels,
				"opened":         stats.Opened,
				"upstreamErrors": stats.UpstreamErrors,
				"upgrades":       stats.Upgrades,
				"requests":       stats.Requests,
			})
		}
	}()

	terminate := make(chan os.Signal, 1)
	signal.Notify(terminate, syscall.SIGTERM, syscall.SIGINT)
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	go func() {
		for range reload {
			tlsFiles, readErr := readTLS()
			if readErr != nil {
				proxy.log(map[string]any{"event": "tls_reload_failed"})
				continue
			}
			if reloadErr := proxy.ReloadTLS(tlsFiles.cert, tlsFiles.key); reloadErr != nil {
				proxy.log(map[string]any{"event": "tls_reload_failed"})
				continue
			}
			proxy.log(map[string]any{"event": "tls_reloaded"})
		}
	}()
	<-terminate
	proxy.Drain()
	os.Exit(0)
}
