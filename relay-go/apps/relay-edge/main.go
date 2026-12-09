package main

// Relay edge process. Mirrors the Worker's bindings and vars:
//
//	EDGE_BACKEND=object|postgres|spike, EDGE_CELL_ID,
//	HYPERDRIVE (Postgres connection string; the Worker's Hyperdrive binding),
//	RELAY_JWKS_URL / RELAY_JWKS / RELAY_AUTH_ISSUER / RELAY_JWT_AUDIENCE,
//	PING_INTERVAL_MS, SILENCE_TIMEOUT_MS, ORPHAN_GRACE_MS, CLIENT_KEEPALIVE,
//	SWEEP_INTERVAL_MS, LEFT_RETENTION_MS, SPLICE_SILENT_BYTES_MAX,
//	SPLICE_SILENT_WINDOW_MS, SPIKE_RESUME_TOKEN_HASHES, SPIKE_ADMIN, SPIKE_DEBUG,
//	EDGE_VERSION, ADMIN_*, ERASE_*, INGRESS_*, DIRECTOR_*.
//
// Runtime substitutions: EDGE_OBJECTS_DIR holds one SQLite file per Durable
// Object (unset keeps objects in memory); PREAUTH_LIMIT_PER_MINUTE is the
// PREAUTH_LIMITER binding (default 60, 0 disables); EDGE_HTTP_ADDR is PORT.

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay-edge/internal/edgeapp"
)

func int64Env(name string) int64 {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0
	}
	return value
}

func main() {
	env := &edgeapp.Env{
		Backend:                os.Getenv("EDGE_BACKEND"),
		Hyperdrive:             os.Getenv("HYPERDRIVE"),
		CellID:                 os.Getenv("EDGE_CELL_ID"),
		JwksURL:                os.Getenv("RELAY_JWKS_URL"),
		Jwks:                   os.Getenv("RELAY_JWKS"),
		AuthIssuer:             os.Getenv("RELAY_AUTH_ISSUER"),
		JWTAudience:            os.Getenv("RELAY_JWT_AUDIENCE"),
		PingInterval:           int64Env("PING_INTERVAL_MS"),
		Silence:                int64Env("SILENCE_TIMEOUT_MS"),
		OrphanGrace:            int64Env("ORPHAN_GRACE_MS"),
		ClientKeepalive:        os.Getenv("CLIENT_KEEPALIVE"),
		SweepInterval:          int64Env("SWEEP_INTERVAL_MS"),
		SweepIntervalSet:       os.Getenv("SWEEP_INTERVAL_MS") != "",
		LeftRetention:          int64Env("LEFT_RETENTION_MS"),
		LeftRetentionSet:       os.Getenv("LEFT_RETENTION_MS") != "",
		SpliceSilentBytesMax:   int64Env("SPLICE_SILENT_BYTES_MAX"),
		SpliceSilentWindowMS:   int64Env("SPLICE_SILENT_WINDOW_MS"),
		SpikeResumeTokenHashes: os.Getenv("SPIKE_RESUME_TOKEN_HASHES"),
		SpikeAdmin:             os.Getenv("SPIKE_ADMIN"),
		SpikeDebug:             os.Getenv("SPIKE_DEBUG"),
		EdgeVersion:            os.Getenv("EDGE_VERSION"),
		AdminSigningKey:        os.Getenv("ADMIN_SIGNING_KEY"),
		AdminIssuer:            os.Getenv("ADMIN_ISSUER"),
		AdminSigningKeyNext:    os.Getenv("ADMIN_SIGNING_KEY_NEXT"),
		AdminRequireJTI:        os.Getenv("ADMIN_REQUIRE_JTI"),
		EraseSigningKey:        os.Getenv("ERASE_SIGNING_KEY"),
		EraseSigningKeyNext:    os.Getenv("ERASE_SIGNING_KEY_NEXT"),
		EraseIssuer:            os.Getenv("ERASE_ISSUER"),
		IngressSecrets:         os.Getenv("INGRESS_SECRETS"),
		IngressTokens:          os.Getenv("INGRESS_TOKENS"),
		IngressOrigins:         os.Getenv("INGRESS_ORIGINS"),
		IngressSourceCIDRs:     os.Getenv("INGRESS_SOURCE_CIDRS"),
		DirectorHostname:       os.Getenv("DIRECTOR_HOSTNAME"),
		DirectorEdgeURL:        os.Getenv("DIRECTOR_EDGE_URL"),
		DirectorFrontDoorURL:   os.Getenv("DIRECTOR_FRONT_DOOR_URL"),
		ObjectsDir:             os.Getenv("EDGE_OBJECTS_DIR"),
		HTTPAddr:               os.Getenv("EDGE_HTTP_ADDR"),
	}
	env.DirectorFrontDoorCountries = os.Getenv("DIRECTOR_FRONT_DOOR_COUNTRIES")
	if limitRaw := os.Getenv("PREAUTH_LIMIT_PER_MINUTE"); limitRaw != "" {
		if limit, err := strconv.Atoi(limitRaw); err == nil {
			env.Limiter = edgeapp.NewSimpleRateLimiter(limit, time.Minute)
		}
	} else {
		env.Limiter = edgeapp.NewSimpleRateLimiter(60, time.Minute)
	}
	registry := edgeapp.NewRegistry(env)
	defer registry.Close()
	handler := &edgeapp.EdgeHandler{Env: env}
	if _, err := env.EdgeConfig(); err != nil {
		log.Fatalf("relay_edge_config: %v", err)
	}
	address := env.HTTPAddr
	if address == "" {
		address = ":8787"
	}
	server := &http.Server{Addr: address, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	done := make(chan struct{})
	go func() {
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
		<-signals
		close(done)
	}()
	go func() {
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("relay_edge_listen: %v", err)
		}
	}()
	<-done
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdown)
}
