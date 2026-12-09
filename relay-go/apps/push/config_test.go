package main

import "testing"

func envMap(values map[string]string) envLookup {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func TestLoadPushConfigDefaultsAndEmptyValues(t *testing.T) {
	config, err := LoadPushConfig(envMap(map[string]string{
		"ORCA_PUSH_PUBLIC_URL":     "https://push.onorca.dev",
		"ORCA_PUSH_FCM_PROJECT_ID": "onorca-cloud",
		"ORCA_PUSH_DATABASE_URL":   "",
		"ORCA_PUSH_APNS_KEY":       "",
	}))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if config.Mode != "active" || config.Port != 8080 || config.DataDir != "./data/push" ||
		config.DatabasePoolMax != 10 || config.Apns != nil ||
		config.ApnsTopic != "com.stably.orca.mobile" || config.TrustedProxyHops != 0 ||
		config.DatabaseURL != "" {
		t.Fatalf("config = %+v", config)
	}
}

func TestLoadPushConfigRejectsPartialAPNsAndBadOrigins(t *testing.T) {
	if _, err := LoadPushConfig(envMap(map[string]string{
		"ORCA_PUSH_PUBLIC_URL":     "https://push.onorca.dev",
		"ORCA_PUSH_FCM_PROJECT_ID": "onorca-cloud",
		"ORCA_PUSH_APNS_KEY":       "-----BEGIN PRIVATE KEY-----",
	})); err == nil {
		t.Fatal("accepted partial APNs credentials")
	}
	for _, origin := range []string{
		"https://push.onorca.dev/",
		"https://push.onorca.dev/path",
		"http://push.onorca.dev",
		"https://push.onorca.dev:443",
	} {
		if _, err := LoadPushConfig(envMap(map[string]string{
			"ORCA_PUSH_PUBLIC_URL":     origin,
			"ORCA_PUSH_FCM_PROJECT_ID": "onorca-cloud",
		})); err == nil {
			t.Fatalf("accepted origin %q", origin)
		}
	}
	if _, err := LoadPushConfig(envMap(map[string]string{
		"ORCA_PUSH_PUBLIC_URL":         "http://localhost:8080",
		"ORCA_PUSH_FCM_PROJECT_ID":     "onorca-cloud",
		"PORT":                         "9090",
		"ORCA_PUSH_TRUSTED_PROXY_HOPS": "1",
	})); err != nil {
		t.Fatalf("loopback rejected: %v", err)
	}
}

func TestLoadPushConfigValidationModeAndPool(t *testing.T) {
	config, err := LoadPushConfig(envMap(map[string]string{
		"ORCA_PUSH_MODE":              "validation",
		"ORCA_PUSH_PUBLIC_URL":        "https://push.onorca.dev",
		"ORCA_PUSH_FCM_PROJECT_ID":    "onorca-cloud",
		"ORCA_PUSH_DATABASE_POOL_MAX": "7",
		"ORCA_PUSH_APNS_TOPIC":        "topic",
		"ORCA_PUSH_APNS_KEY_ID":       "",
		"ORCA_PUSH_APPLE_TEAM_ID":     "",
	}))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if config.Mode != "validation" || config.DatabasePoolMax != 7 || config.ApnsTopic != "topic" {
		t.Fatalf("config = %+v", config)
	}
	if _, err := LoadPushConfig(envMap(map[string]string{
		"ORCA_PUSH_PUBLIC_URL":        "https://push.onorca.dev",
		"ORCA_PUSH_FCM_PROJECT_ID":    "onorca-cloud",
		"ORCA_PUSH_DATABASE_POOL_MAX": "101",
	})); err == nil {
		t.Fatal("accepted pool max 101")
	}
}
