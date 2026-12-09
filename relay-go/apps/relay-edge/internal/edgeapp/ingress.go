package edgeapp

// Port of cloud/apps/relay-edge/src/ingress.ts.

import (
	"crypto/sha256"
	"crypto/subtle"
	"regexp"
	"strings"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// Ingress is a trusted ingress hop's claim plus the client country it carried.
type Ingress struct {
	Name     string
	Origin   string
	ClientIP string
	Country  string
}

var (
	countryPattern = regexp.MustCompile(`^[A-Z]{2}$`)
	ingressName    = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

// readIngress returns the trusted ingress claim, or nil for a direct request.
// A header that fails to verify is treated as absent.
func readIngress(config *EdgeConfig, headers map[string]string) *Ingress {
	header := headers[relaycontract.INGRESS_HEADER]
	if header == "" {
		return nil
	}
	if !strings.HasPrefix(header, "v1s ") {
		now := nowMs()
		claim := relaycontract.VerifyIngressHeader(header, config.IngressSecrets, now)
		if claim == nil {
			return nil
		}
		return &Ingress{Name: claim.Name, Origin: claim.Origin, ClientIP: claim.ClientIP}
	}
	parts := strings.Split(header, " ")
	if len(config.IngressToken.Tokens) == 0 || len(parts) != 4 {
		return nil
	}
	name, origin, token := parts[1], parts[2], parts[3]
	if !ingressName.MatchString(name) {
		return nil
	}
	originAllowed := false
	for _, candidate := range config.IngressToken.Origins {
		if candidate == origin {
			originAllowed = true
			break
		}
	}
	if !originAllowed {
		return nil
	}
	if !fromTokenSource(config, headers) {
		return nil
	}
	if !tokenMatches(config.IngressToken.Tokens, token) {
		return nil
	}
	clientIP := strings.TrimSpace(headers["x-orca-client-ip"])
	if _, _, ok := parseIP(clientIP); !ok {
		return nil
	}
	country := strings.ToUpper(strings.TrimSpace(headers["x-orca-client-country"]))
	ingress := &Ingress{Name: name, Origin: origin, ClientIP: clientIP}
	if countryPattern.MatchString(country) {
		ingress.Country = country
	}
	return ingress
}

// tokenMatches compares SHA-256 digests so neither length nor content leaks
// through timing.
func tokenMatches(tokens []string, presented string) bool {
	mine := sha256.Sum256([]byte(presented))
	match := false
	for _, token := range tokens {
		theirs := sha256.Sum256([]byte(token))
		match = match || subtle.ConstantTimeCompare(mine[:], theirs[:]) == 1
	}
	return match
}
