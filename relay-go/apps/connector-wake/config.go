package main

// Port of cloud/apps/connector-wake/src/env.ts.

import (
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Env is the Worker's environment, with the Cloudflare bindings replaced by
// in-process equivalents:
//   - CONNECTOR_HOST: HostRegistry (default: serialized in-process actors);
//   - METRICS: MetricsSink (default: discard);
//   - PREAUTH_LIMITER: RateLimiter (default: in-process 100/min per source);
//   - request.cf: CF-IPCountry / CF-IPContinent / CF-Cola request headers;
//   - ALERT_STATE for alerts: KVStore.
type Env struct {
	// WAKE_JWKS_URL is verified against the auth service's JWKS (stale-if-error
	// per process, then the process's last good set in the JWKS cache).
	// WAKE_JWKS (inline set) is for local tests and the spike only.
	WakeJWKSURL    string
	WakeJWKS       string
	WakeAuthIssuer string
	// WakeRefuseCountries is a comma-separated list of ISO countries whose
	// upgrades are closed 4403 (default CN).
	WakeRefuseCountries    string
	WakeRefuseCountriesSet bool
	// The connector's publisher key (HS256, >= 32 chars) and its issuer;
	// WakeAdminKeyNext while rotating.
	WakeAdminKey     string
	WakeAdminKeyNext string
	WakeAdminIssuer  string
	SpikeDebug       string
	EdgeVersion      string
	Metrics          MetricsSink
	PreAuthLimiter   RateLimiter
	HTTPClient       *http.Client
	Logger           *log.Logger
	Now              func() time.Time
	Rand             io.Reader
	// WriteTimeout bounds one socket send (default 10 s, as the relay's
	// GorillaSocket.Send).
	WriteTimeout time.Duration

	// Owned by the Worker; tests may supply a stub.
	Hosts HostRegistry

	cfgOnce     sync.Once
	cfg         *WakeConfig
	cfgErr      error
	limiterOnce sync.Once
	ownLimiter  RateLimiter
}

// WakeConfig is the validated per-environment configuration.
type WakeConfig struct {
	RefuseCountries map[string]struct{}
}

const defaultRefuseCountries = "CN"

var twoLetterCountry = regexp.MustCompile(`^[A-Z]{2}$`)

// WakeConfigOf validates the environment once per process; a misconfigured
// deploy fails every request loudly.
func (env *Env) WakeConfigOf() (*WakeConfig, error) {
	env.cfgOnce.Do(func() {
		env.cfg, env.cfgErr = validateWakeConfig(env)
	})
	return env.cfg, env.cfgErr
}

func validateWakeConfig(env *Env) (*WakeConfig, error) {
	if env.WakeJWKSURL == "" && env.WakeJWKS == "" {
		return nil, errors.New("connector_wake_config_jwks")
	}
	if env.WakeJWKSURL != "" && env.WakeAuthIssuer == "" {
		return nil, errors.New("connector_wake_config_issuer")
	}
	if env.WakeAdminKey == "" || len(env.WakeAdminKey) < 32 || env.WakeAdminIssuer == "" {
		return nil, errors.New("connector_wake_config_admin")
	}
	// A rotation key, once set, must be as strong as the primary ('' counts as
	// cleared).
	if env.WakeAdminKeyNext != "" && len(env.WakeAdminKeyNext) < 32 {
		return nil, errors.New("connector_wake_config_admin_next")
	}
	raw := defaultRefuseCountries
	if env.WakeRefuseCountriesSet {
		raw = env.WakeRefuseCountries
	}
	countries := map[string]struct{}{}
	for _, country := range strings.Split(raw, ",") {
		country = strings.ToUpper(strings.TrimSpace(country))
		if country == "" {
			continue
		}
		if !twoLetterCountry.MatchString(country) {
			return nil, errors.New("connector_wake_config_refuse_countries")
		}
		countries[country] = struct{}{}
	}
	return &WakeConfig{RefuseCountries: countries}, nil
}

// NewEnvFromOS reads the worker's environment variables.
func NewEnvFromOS() *Env {
	refuse, refuseSet := os.LookupEnv("WAKE_REFUSE_COUNTRIES")
	return &Env{
		WakeJWKSURL:            os.Getenv("WAKE_JWKS_URL"),
		WakeJWKS:               os.Getenv("WAKE_JWKS"),
		WakeAuthIssuer:         os.Getenv("WAKE_AUTH_ISSUER"),
		WakeRefuseCountries:    refuse,
		WakeRefuseCountriesSet: refuseSet,
		WakeAdminKey:           os.Getenv("WAKE_ADMIN_KEY"),
		WakeAdminKeyNext:       os.Getenv("WAKE_ADMIN_KEY_NEXT"),
		WakeAdminIssuer:        os.Getenv("WAKE_ADMIN_ISSUER"),
		SpikeDebug:             os.Getenv("SPIKE_DEBUG"),
		EdgeVersion:            os.Getenv("EDGE_VERSION"),
	}
}

func (env *Env) httpClient() *http.Client {
	if env.HTTPClient != nil {
		return env.HTTPClient
	}
	return http.DefaultClient
}

func (env *Env) logger() *log.Logger {
	if env.Logger != nil {
		return env.Logger
	}
	return log.Default()
}

func (env *Env) now() time.Time {
	if env.Now != nil {
		return env.Now()
	}
	return time.Now()
}

const defaultWriteTimeout = 10 * time.Second

func (env *Env) writeTimeout() time.Duration {
	if env.WriteTimeout > 0 {
		return env.WriteTimeout
	}
	return defaultWriteTimeout
}

func (env *Env) rand() io.Reader {
	if env.Rand != nil {
		return env.Rand
	}
	return rand.Reader
}

func (env *Env) limiter() RateLimiter {
	if env.PreAuthLimiter != nil {
		return env.PreAuthLimiter
	}
	env.limiterOnce.Do(func() {
		env.ownLimiter = NewMemoryRateLimiter(100, time.Minute)
	})
	return env.ownLimiter
}
