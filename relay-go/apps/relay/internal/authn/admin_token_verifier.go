package authn

// Port of cloud/apps/relay/src/authentication/admin-token-verifier.ts.

import (
	"net/url"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/config"
)

var RelayMonitorAdminRoutes = []string{
	"/v1/admin/admission-selector/status",
	"/v1/admin/cell-status",
	"/v1/admin/evacuation-status",
	"/v1/admin/host-whereabouts",
	"/v1/admin/regional-rehome-control",
	"/v1/admin/regional-rehome-preview",
	"/v1/admin/runtime-status",
}

var RelayFenceAdminRoutes = append(append([]string{}, RelayMonitorAdminRoutes...),
	"/v1/admin/evacuation-capacity",
	"/v1/admin/cell-fence-attempt-status",
)

var RelayCapacityAdminRoutes = []string{
	"/v1/admin/admission-selector/status",
	"/v1/admin/admission-selector/apply",
	"/v1/admin/cell-state",
	"/v1/admin/cell-status",
	"/v1/admin/runtime-status",
	"/v1/admin/drain",
}

var RelayAsiaProofAdminRoutes = []string{
	"/v1/admin/admission-selector/status",
	"/v1/admin/admission-selector/apply-staging-asia-proof",
	"/v1/admin/cell-status",
	"/v1/admin/runtime-status",
}

var RelayFenceBrokerAdminRoutes = append(append([]string{}, RelayFenceAdminRoutes...),
	"/v1/admin/cell-fence-adopt-legacy",
	"/v1/admin/cell-fence-commit-legacy-adoption",
	"/v1/admin/cell-fence-attest",
	"/v1/admin/cell-fence-attempt-prepare",
	"/v1/admin/cell-fence-attempt-start",
	"/v1/admin/cell-fence-attempt-plan",
	"/v1/admin/cell-fence-attempt-operation",
	"/v1/admin/cell-fence-attempt-abort",
	"/v1/admin/migration-supersede-cell",
)

// RelayAdminIdentity is the service-account role a token proves.
type RelayAdminIdentity string

const (
	RelayAdminIdentityDeploy      RelayAdminIdentity = "deploy"
	RelayAdminIdentityCapacity    RelayAdminIdentity = "capacity"
	RelayAdminIdentityAsiaProof   RelayAdminIdentity = "asia-proof"
	RelayAdminIdentityMonitor     RelayAdminIdentity = "monitor"
	RelayAdminIdentityFence       RelayAdminIdentity = "fence"
	RelayAdminIdentityFenceBroker RelayAdminIdentity = "fence-broker"
)

var googleIssuers = []string{"https://accounts.google.com", "accounts.google.com"}

func newGoogleRemoteJWKSet(jwksURL string) *remoteJWKSet {
	parsed, err := url.Parse(jwksURL)
	if err != nil {
		parsed = &url.URL{}
	}
	return newRemoteJWKSet(parsed, nil, nil, nil)
}

func googleServiceTokenParser(audience string) *jwt.Parser {
	return jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithAudience(audience),
	)
}

func googleIssuerAllowed(claims jwt.MapClaims) bool {
	issuer, _ := claims["iss"].(string)
	for _, allowed := range googleIssuers {
		if issuer == allowed {
			return true
		}
	}
	return false
}

func createGoogleServiceTokenVerifier(input struct {
	jwksURL        string
	audience       string
	serviceAccount string
}) func(token string) bool {
	jwks := newGoogleRemoteJWKSet(input.jwksURL)
	parser := googleServiceTokenParser(input.audience)
	return func(token string) bool {
		claims := jwt.MapClaims{}
		parsed, err := parser.ParseWithClaims(token, claims, jwks.Keyfunc)
		if err != nil || !parsed.Valid || !googleIssuerAllowed(claims) {
			return false
		}
		email, _ := claims["email"].(string)
		emailVerified, _ := claims["email_verified"].(bool)
		return email == input.serviceAccount && emailVerified
	}
}

func createGoogleServiceTokenIdentityVerifier(input struct {
	jwksURL         string
	audience        string
	serviceAccounts map[string]RelayAdminIdentity
}) func(token string) (RelayAdminIdentity, bool) {
	jwks := newGoogleRemoteJWKSet(input.jwksURL)
	parser := googleServiceTokenParser(input.audience)
	return func(token string) (RelayAdminIdentity, bool) {
		claims := jwt.MapClaims{}
		parsed, err := parser.ParseWithClaims(token, claims, jwks.Keyfunc)
		if err != nil || !parsed.Valid || !googleIssuerAllowed(claims) {
			return "", false
		}
		emailVerified, _ := claims["email_verified"].(bool)
		email, ok := claims["email"].(string)
		if !emailVerified || !ok {
			return "", false
		}
		identity, found := input.serviceAccounts[email]
		return identity, found
	}
}

// RelayAdminIdentityMayAccess answers whether an identity may call a route.
func RelayAdminIdentityMayAccess(identity RelayAdminIdentity, route string) bool {
	switch identity {
	case RelayAdminIdentityDeploy:
		return strings.HasPrefix(route, "/v1/admin/")
	case RelayAdminIdentityCapacity:
		return containsString(RelayCapacityAdminRoutes, route)
	case RelayAdminIdentityAsiaProof:
		return containsString(RelayAsiaProofAdminRoutes, route)
	case RelayAdminIdentityMonitor:
		return containsString(RelayMonitorAdminRoutes, route)
	case RelayAdminIdentityFence:
		return containsString(RelayFenceAdminRoutes, route)
	default:
		return containsString(RelayFenceBrokerAdminRoutes, route)
	}
}

// CreateReadOnlyAdminTokenVerifier admits monitor and fence accounts only.
func CreateReadOnlyAdminTokenVerifier(cfg config.RelayConfig) func(token string) bool {
	serviceAccounts := make(map[string]RelayAdminIdentity)
	if cfg.MonitorServiceAccount != "" {
		serviceAccounts[cfg.MonitorServiceAccount] = RelayAdminIdentityMonitor
	}
	if cfg.FenceServiceAccount != "" {
		serviceAccounts[cfg.FenceServiceAccount] = RelayAdminIdentityFence
	}
	if len(serviceAccounts) == 0 {
		return func(string) bool { return false }
	}
	verifyIdentity := createGoogleServiceTokenIdentityVerifier(struct {
		jwksURL         string
		audience        string
		serviceAccounts map[string]RelayAdminIdentity
	}{
		jwksURL:         cfg.AdminJwksURL,
		audience:        cfg.AdminAudience,
		serviceAccounts: serviceAccounts,
	})
	return func(token string) bool {
		_, ok := verifyIdentity(token)
		return ok
	}
}

// CreateAdminTokenVerifier admits configured Google service accounts and, when
// a route is supplied, checks its route allowlist.
func CreateAdminTokenVerifier(cfg config.RelayConfig) func(token string, route string) bool {
	serviceAccounts := map[string]RelayAdminIdentity{
		cfg.DeployServiceAccount: RelayAdminIdentityDeploy,
	}
	if cfg.CapacityServiceAccount != "" {
		serviceAccounts[cfg.CapacityServiceAccount] = RelayAdminIdentityCapacity
	}
	if cfg.AsiaProofServiceAccount != "" {
		serviceAccounts[cfg.AsiaProofServiceAccount] = RelayAdminIdentityAsiaProof
	}
	if cfg.MonitorServiceAccount != "" {
		serviceAccounts[cfg.MonitorServiceAccount] = RelayAdminIdentityMonitor
	}
	if cfg.FenceServiceAccount != "" {
		serviceAccounts[cfg.FenceServiceAccount] = RelayAdminIdentityFence
	}
	if cfg.FenceBrokerServiceAccount != "" {
		serviceAccounts[cfg.FenceBrokerServiceAccount] = RelayAdminIdentityFenceBroker
	}
	verifyIdentity := createGoogleServiceTokenIdentityVerifier(struct {
		jwksURL         string
		audience        string
		serviceAccounts map[string]RelayAdminIdentity
	}{
		jwksURL:         cfg.AdminJwksURL,
		audience:        cfg.AdminAudience,
		serviceAccounts: serviceAccounts,
	})
	return func(token string, route string) bool {
		identity, ok := verifyIdentity(token)
		return ok && (route == "" || RelayAdminIdentityMayAccess(identity, route))
	}
}

// CreateRegionalRehomeControlApplyTokenVerifier admits the deploy account.
func CreateRegionalRehomeControlApplyTokenVerifier(cfg config.RelayConfig) func(token string) bool {
	return createGoogleServiceTokenVerifier(struct {
		jwksURL        string
		audience       string
		serviceAccount string
	}{
		jwksURL:        cfg.AdminJwksURL,
		audience:       cfg.AdminAudience,
		serviceAccount: cfg.DeployServiceAccount,
	})
}

// CreateRuntimeTokenVerifier admits the cell runtime identity on the heartbeat
// audience.
func CreateRuntimeTokenVerifier(cfg config.RelayConfig) func(token string) bool {
	if cfg.HeartbeatAudience == "" {
		return func(string) bool { return false }
	}
	return createGoogleServiceTokenVerifier(struct {
		jwksURL        string
		audience       string
		serviceAccount string
	}{
		jwksURL:        cfg.AdminJwksURL,
		audience:       cfg.HeartbeatAudience,
		serviceAccount: cfg.RuntimeServiceAccount,
	})
}

// CreateRegionalRehomeTokenVerifier admits the rehome director on the rehome
// audience.
func CreateRegionalRehomeTokenVerifier(cfg config.RelayConfig) func(token string) bool {
	if cfg.RehomeAudience == "" || cfg.RehomeDirectorServiceAccount == "" {
		return func(string) bool { return false }
	}
	return createGoogleServiceTokenVerifier(struct {
		jwksURL        string
		audience       string
		serviceAccount string
	}{
		jwksURL:        cfg.AdminJwksURL,
		audience:       cfg.RehomeAudience,
		serviceAccount: cfg.RehomeDirectorServiceAccount,
	})
}

// CreateRegionalRehomeRuntimeTokenVerifier admits the cell runtime identity on
// the rehome audience.
func CreateRegionalRehomeRuntimeTokenVerifier(cfg config.RelayConfig) func(token string) bool {
	if cfg.RehomeAudience == "" {
		return func(string) bool { return false }
	}
	return createGoogleServiceTokenVerifier(struct {
		jwksURL        string
		audience       string
		serviceAccount string
	}{
		jwksURL:        cfg.AdminJwksURL,
		audience:       cfg.RehomeAudience,
		serviceAccount: cfg.RuntimeServiceAccount,
	})
}
