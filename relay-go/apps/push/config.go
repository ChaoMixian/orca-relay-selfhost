package main

// Port of cloud/apps/push/src/config.ts.

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

// PushDatabasePoolMax mirrors PUSH_DATABASE_POOL_MAX.
const PushDatabasePoolMax = 10

// ApnsCredentials is the APNs key credential.
type ApnsCredentials struct {
	KeyPEM string
	KeyID  string
	TeamID string
}

// PushConfig mirrors the TS PushConfig.
type PushConfig struct {
	Mode             string // active | validation
	Port             int
	PublicURL        string
	DatabaseURL      string
	DataDir          string
	DatabasePoolMax  int
	Apns             *ApnsCredentials
	ApnsTopic        string
	FcmProjectID     string
	TrustedProxyHops int
}

var (
	apnsIDPattern     = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	fcmProjectPattern = regexp.MustCompile(`^[a-z0-9-]{4,64}$`)
)

type envLookup func(key string) (string, bool)

func parseInteger(value string) (int64, bool) {
	number, err := strconv.ParseFloat(value, 64)
	if err != nil || number != float64(int64(number)) {
		return 0, false
	}
	return int64(number), true
}

// LoadPushConfig parses the environment exactly as the zod schema does.
func LoadPushConfig(getenv envLookup) (PushConfig, error) {
	read := func(key string) (string, bool) {
		value, ok := getenv(key)
		if !ok {
			return "", false
		}
		if key != "ORCA_PUSH_MODE" && strings.TrimSpace(value) == "" {
			return "", false
		}
		return value, true
	}
	mode := "active"
	if value, ok := read("ORCA_PUSH_MODE"); ok {
		if value != "active" && value != "validation" {
			return PushConfig{}, errors.New("ORCA_PUSH_MODE must be active or validation")
		}
		mode = value
	}
	port := int64(8080)
	if value, ok := read("PORT"); ok {
		parsed, valid := parseInteger(value)
		if !valid || parsed <= 0 {
			return PushConfig{}, errors.New("PORT must be a positive integer")
		}
		port = parsed
	}
	publicURL, ok := read("ORCA_PUSH_PUBLIC_URL")
	if !ok {
		return PushConfig{}, errors.New("ORCA_PUSH_PUBLIC_URL is required")
	}
	canonical, err := canonicalOrigin(publicURL, "ORCA_PUSH_PUBLIC_URL")
	if err != nil {
		return PushConfig{}, err
	}
	dataDir := "./data/push"
	if value, ok := read("ORCA_PUSH_DATA_DIR"); ok {
		dataDir = value
	}
	poolMax := int64(PushDatabasePoolMax)
	if value, ok := read("ORCA_PUSH_DATABASE_POOL_MAX"); ok {
		parsed, valid := parseInt64String(value)
		if !valid || parsed <= 0 || parsed > 100 {
			return PushConfig{}, errors.New("ORCA_PUSH_DATABASE_POOL_MAX must be a positive integer up to 100")
		}
		poolMax = parsed
	}
	apnsKey, hasApnsKey := read("ORCA_PUSH_APNS_KEY")
	apnsKeyID, hasApnsKeyID := read("ORCA_PUSH_APNS_KEY_ID")
	teamID, hasTeamID := read("ORCA_PUSH_APPLE_TEAM_ID")
	if hasApnsKeyID && !apnsIDPattern.MatchString(apnsKeyID) {
		return PushConfig{}, errors.New("ORCA_PUSH_APNS_KEY_ID must be 10 uppercase letters or digits")
	}
	if hasTeamID && !apnsIDPattern.MatchString(teamID) {
		return PushConfig{}, errors.New("ORCA_PUSH_APPLE_TEAM_ID must be 10 uppercase letters or digits")
	}
	apnsTopic := contract.PUSH_DEFAULTS.APNSTopic
	if value, ok := read("ORCA_PUSH_APNS_TOPIC"); ok {
		if len(value) < 1 || len(value) > 255 {
			return PushConfig{}, errors.New("ORCA_PUSH_APNS_TOPIC must be 1-255 characters")
		}
		apnsTopic = value
	}
	fcmProjectID, ok := read("ORCA_PUSH_FCM_PROJECT_ID")
	if !ok {
		return PushConfig{}, errors.New("ORCA_PUSH_FCM_PROJECT_ID is required")
	}
	if !fcmProjectPattern.MatchString(fcmProjectID) {
		return PushConfig{}, errors.New("ORCA_PUSH_FCM_PROJECT_ID must match ^[a-z0-9-]{4,64}$")
	}
	trustedProxyHops := int64(0)
	if value, ok := read("ORCA_PUSH_TRUSTED_PROXY_HOPS"); ok {
		parsed, valid := parseInt64String(value)
		if !valid || parsed < 0 || parsed > 8 {
			return PushConfig{}, errors.New("ORCA_PUSH_TRUSTED_PROXY_HOPS must be between 0 and 8")
		}
		trustedProxyHops = parsed
	}
	present := 0
	for _, ok := range []bool{hasApnsKey, hasApnsKeyID, hasTeamID} {
		if ok {
			present++
		}
	}
	var apns *ApnsCredentials
	if present != 0 {
		if present != 3 {
			return PushConfig{}, errors.New("APNs key, key id, and team id must be configured together")
		}
		if !strings.Contains(apnsKey, "-----BEGIN") {
			return PushConfig{}, errors.New("ORCA_PUSH_APNS_KEY must be PEM text")
		}
		apns = &ApnsCredentials{KeyPEM: apnsKey, KeyID: apnsKeyID, TeamID: teamID}
	}
	return PushConfig{
		Mode:             mode,
		Port:             int(port),
		PublicURL:        canonical,
		DatabaseURL:      optionalDatabaseURL(read),
		DataDir:          dataDir,
		DatabasePoolMax:  int(poolMax),
		Apns:             apns,
		ApnsTopic:        apnsTopic,
		FcmProjectID:     fcmProjectID,
		TrustedProxyHops: int(trustedProxyHops),
	}, nil
}

func optionalDatabaseURL(read func(string) (string, bool)) string {
	value, _ := read("ORCA_PUSH_DATABASE_URL")
	return value
}

func parseInt64String(value string) (int64, bool) {
	number, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return 0, false
	}
	return number, true
}

func canonicalOrigin(value string, name string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("%s must be a URL", name)
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Host)
	if scheme == "https" && strings.HasSuffix(host, ":443") {
		host = strings.TrimSuffix(host, ":443")
	}
	if scheme == "http" && strings.HasSuffix(host, ":80") {
		host = strings.TrimSuffix(host, ":80")
	}
	origin := scheme + "://" + host
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%s must be an origin", name)
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", fmt.Errorf("%s must be an origin", name)
	}
	loopback := parsed.Hostname() == "127.0.0.1" ||
		parsed.Hostname() == "localhost" ||
		parsed.Hostname() == "::1"
	if parsed.Scheme != "https" && !(loopback && parsed.Scheme == "http") {
		return "", fmt.Errorf("%s must use HTTPS outside loopback development", name)
	}
	// Node's URL.origin has no trailing slash; require the input to equal it
	// rather than silently normalizing.
	if origin != value {
		return "", fmt.Errorf("%s must be an origin", name)
	}
	return value, nil
}

// LoadPushConfigFromProcess reads os.Environ.
func LoadPushConfigFromProcess() (PushConfig, error) {
	return LoadPushConfig(os.LookupEnv)
}
