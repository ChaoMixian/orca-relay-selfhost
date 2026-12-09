package relaycontract

// Port of cloud/packages/relay-contract/src/ingress-header.ts.
//
// Signed front-door header. A stateless ingress proxy (one hostname per
// ingress, e.g. the Hong Kong one for mainland China hosts) re-originates
// requests to the relay edge and adds
//
//	x-orca-ingress: v1 <name> <origin> <client-ip> <unix-seconds> <hmac-sha256 base64url>
//
// The MAC covers everything before it, under a secret shared by the edge and
// its ingresses. The edge trusts the fields only when the MAC verifies inside
// the skew window; otherwise it behaves as if the header were absent.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"math"
	"regexp"
	"strconv"
	"strings"
)

const (
	// INGRESS_HEADER is the signed front-door header name.
	INGRESS_HEADER = "x-orca-ingress"
	// INGRESS_MAX_SKEW_SECONDS is the accepted clock skew.
	INGRESS_MAX_SKEW_SECONDS = 120
	// INGRESS_SECRET_MIN_LENGTH is the minimum configured secret length;
	// shorter secrets are a misconfiguration, not a key.
	INGRESS_SECRET_MIN_LENGTH = 32
)

// IngressClaim is the verified claim carried by the header.
type IngressClaim struct {
	// Name is the metric label for the ingress, e.g. 'cn'.
	Name string
	// Origin is the origin the client dialled (https://cn.relay.example). The
	// host proof binds this origin.
	Origin string
	// ClientIP is the client's address as the ingress saw it. Pre-auth limits
	// key on it.
	ClientIP string
}

var (
	ingressNamePattern    = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	ingressIPPattern      = regexp.MustCompile(`^[0-9A-Fa-f:.]{2,45}$`)
	ingressSecondsPattern = regexp.MustCompile(`^[0-9]{1,12}$`)
	ingressMACPattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

var ingressBase64URL = base64.RawURLEncoding

func ingressSign(secret string, data []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(data)
	return mac.Sum(nil)
}

// SignIngressHeader signs the claim at nowMs. The result is the complete
// header value.
func SignIngressHeader(secret string, claim IngressClaim, nowMs int64) string {
	seconds := int64(math.Floor(float64(nowMs) / 1000))
	signed := "v1 " + claim.Name + " " + claim.Origin + " " + claim.ClientIP + " " + strconv.FormatInt(seconds, 10)
	mac := ingressSign(secret, []byte(signed))
	return signed + " " + ingressBase64URL.EncodeToString(mac)
}

// VerifyIngressHeader verifies a header value. secrets holds every accepted
// secret (current first, then any being rotated out). An empty value or an
// empty secret list returns nil; a nil return means "treat as absent".
func VerifyIngressHeader(value string, secrets []string, nowMs int64) *IngressClaim {
	if value == "" || len(secrets) == 0 {
		return nil
	}
	parts := strings.Split(value, " ")
	if len(parts) != 6 || parts[0] != "v1" {
		return nil
	}
	name, origin, clientIP, secondsText, macText := parts[1], parts[2], parts[3], parts[4], parts[5]
	if !ingressNamePattern.MatchString(name) || !isCanonicalOrigin(origin, false) ||
		!ingressIPPattern.MatchString(clientIP) || !ingressSecondsPattern.MatchString(secondsText) {
		return nil
	}
	seconds, err := strconv.ParseInt(secondsText, 10, 64)
	if err != nil {
		return nil
	}
	if math.Abs(float64(nowMs)/1000-float64(seconds)) > INGRESS_MAX_SKEW_SECONDS {
		return nil
	}
	if !ingressMACPattern.MatchString(macText) {
		return nil
	}
	data := []byte(strings.Join(parts[:5], " "))
	signature, err := ingressBase64URL.DecodeString(macText)
	if err != nil {
		return nil
	}
	for _, secret := range secrets {
		if hmac.Equal(ingressSign(secret, data), signature) {
			return &IngressClaim{Name: name, Origin: origin, ClientIP: clientIP}
		}
	}
	return nil
}
