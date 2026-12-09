package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var emailShapeRe = regexp.MustCompile(`^[\x21-\x7e]+@[\x21-\x7e]+$`)

// AllowedEmail reports whether the email matches the configured allowlists.
func AllowedEmail(config UpstreamConfig, value string) bool {
	if !emailShapeRe.MatchString(value) || strings.Count(value, "@") != 1 {
		return false
	}
	email := strings.ToLower(value)
	for _, allowed := range config.AllowedEmails {
		if allowed == email {
			return true
		}
	}
	domain := ""
	if index := strings.Index(email, "@"); index >= 0 {
		domain = email[index+1:]
	}
	for _, allowed := range config.AllowedDomains {
		if allowed == domain {
			return true
		}
	}
	return len(config.AllowedEmails) == 0 && len(config.AllowedDomains) == 0 && config.AllowAny
}

type discoveryDocument struct {
	Issuer                            string   `json:"issuer"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	UserInfoEndpoint                  string   `json:"userinfo_endpoint"`
}

// UpstreamClient performs OIDC discovery, authorization and code exchange.
type UpstreamClient struct {
	cfg      *UpstreamConfig
	callback string
	client   *http.Client

	mu           sync.Mutex
	cache        *discoveryDocument
	cacheExpires int64
}

// UpstreamOIDC builds an upstream OIDC client for the given config.
func UpstreamOIDC(config *UpstreamConfig, callback string) *UpstreamClient {
	return &UpstreamClient{
		cfg:      config,
		callback: callback,
		client: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirect")
			},
		},
	}
}

func isLoopbackHostname(hostname string) bool {
	switch hostname {
	case "localhost", "127.0.0.1", "::1", "[::1]":
		return true
	}
	return false
}

func urlOrigin(u *url.URL) string {
	host := strings.ToLower(u.Host)
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" && strings.HasSuffix(host, ":443") {
		host = strings.TrimSuffix(host, ":443")
	}
	if scheme == "http" && strings.HasSuffix(host, ":80") {
		host = strings.TrimSuffix(host, ":80")
	}
	return scheme + "://" + host
}

func (u *UpstreamClient) validateEndpoint(endpoint string) error {
	target, err := url.Parse(endpoint)
	if err != nil {
		return errors.New("invalid_endpoint")
	}
	issuer, err := url.Parse(u.cfg.Issuer)
	if err != nil {
		return errors.New("invalid_endpoint")
	}
	if target.Scheme != "https" {
		loopback := issuer.Scheme == "http" && target.Scheme == "http" && isLoopbackHostname(target.Hostname())
		if !loopback {
			return errors.New("invalid_endpoint")
		}
	}
	if !u.cfg.AllowCrossOrigin && urlOrigin(target) != urlOrigin(issuer) {
		return errors.New("invalid_endpoint_origin")
	}
	return nil
}

func (u *UpstreamClient) fetchJSON(endpoint, method string, headers map[string]string, body string) ([]byte, error) {
	if err := u.validateEndpoint(endpoint); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, err
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response, err := u.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, errors.New("upstream request failed")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil {
		return nil, err
	}
	if len(data) > 65536 {
		return nil, errors.New("upstream response too large")
	}
	return data, nil
}

func parseDiscovery(data []byte) (*discoveryDocument, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	getString := func(key string) (string, bool) {
		value, present := raw[key]
		if !present {
			return "", false
		}
		var text string
		if err := json.Unmarshal(value, &text); err != nil {
			return "", false
		}
		return text, true
	}
	var document discoveryDocument
	var ok bool
	if document.Issuer, ok = getString("issuer"); !ok {
		return nil, errors.New("invalid discovery document")
	}
	if value, present := raw["token_endpoint_auth_methods_supported"]; present {
		var methods []string
		if err := json.Unmarshal(value, &methods); err != nil || methods == nil {
			return nil, errors.New("invalid discovery document")
		}
		document.TokenEndpointAuthMethodsSupported = methods
	}
	if document.AuthorizationEndpoint, ok = getString("authorization_endpoint"); !ok || !absoluteURL(document.AuthorizationEndpoint) {
		return nil, errors.New("invalid_endpoint")
	}
	if document.TokenEndpoint, ok = getString("token_endpoint"); !ok || !absoluteURL(document.TokenEndpoint) {
		return nil, errors.New("invalid_endpoint")
	}
	if document.JWKSURI, ok = getString("jwks_uri"); !ok || !absoluteURL(document.JWKSURI) {
		return nil, errors.New("invalid_endpoint")
	}
	if _, present := raw["userinfo_endpoint"]; present {
		value, ok := getString("userinfo_endpoint")
		if !ok || !absoluteURL(value) {
			return nil, errors.New("invalid_endpoint")
		}
		document.UserInfoEndpoint = value
	}
	return &document, nil
}

func absoluteURL(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil {
		return false
	}
	return parsed.IsAbs() && parsed.Scheme != ""
}

func (u *UpstreamClient) discovery() (*discoveryDocument, error) {
	u.mu.Lock()
	if u.cache != nil && u.cacheExpires > time.Now().UnixMilli() {
		document := u.cache
		u.mu.Unlock()
		return document, nil
	}
	u.mu.Unlock()

	endpoint := strings.TrimSuffix(u.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	data, err := u.fetchJSON(endpoint, http.MethodGet, nil, "")
	if err != nil {
		return nil, err
	}
	document, err := parseDiscovery(data)
	if err != nil {
		return nil, err
	}
	if document.Issuer != u.cfg.Issuer {
		return nil, errors.New("issuer mismatch")
	}
	for _, endpoint := range []string{
		document.AuthorizationEndpoint,
		document.TokenEndpoint,
		document.JWKSURI,
		document.UserInfoEndpoint,
	} {
		if endpoint != "" {
			if err := u.validateEndpoint(endpoint); err != nil {
				return nil, err
			}
		}
	}
	u.mu.Lock()
	u.cache = document
	u.cacheExpires = time.Now().UnixMilli() + 300_000
	u.mu.Unlock()
	return document, nil
}

// Authorize builds the provider authorization URL.
func (u *UpstreamClient) Authorize(state, nonce, challenge string) (string, error) {
	document, err := u.discovery()
	if err != nil {
		return "", err
	}
	target, err := url.Parse(document.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	query := target.Query()
	query.Set("client_id", u.cfg.ClientID)
	query.Set("response_type", "code")
	query.Set("redirect_uri", u.callback)
	query.Set("scope", "openid email profile")
	query.Set("state", state)
	query.Set("nonce", nonce)
	query.Set("code_challenge", challenge)
	query.Set("code_challenge_method", "S256")
	target.RawQuery = query.Encode()
	return target.String(), nil
}

// Exchange redeems an authorization code and returns the verified identity.
func (u *UpstreamClient) Exchange(code, verifier, nonce string) (*Identity, error) {
	document, err := u.discovery()
	if err != nil {
		return nil, err
	}
	pairs := []formPair{
		{"grant_type", "authorization_code"},
		{"code", code},
		{"redirect_uri", u.callback},
		{"client_id", u.cfg.ClientID},
		{"code_verifier", verifier},
	}
	headers := map[string]string{"content-type": "application/x-www-form-urlencoded"}
	if u.cfg.ClientSecret != "" {
		supported := document.TokenEndpointAuthMethodsSupported
		if supported == nil {
			supported = []string{"client_secret_basic"}
		}
		method := u.cfg.TokenEndpointAuthMethod
		if method == "" {
			if containsString(supported, "client_secret_basic") {
				method = "client_secret_basic"
			} else if containsString(supported, "client_secret_post") {
				method = "client_secret_post"
			}
		}
		if method == "" {
			return nil, errors.New("unsupported_client_authentication")
		}
		if method == "client_secret_post" {
			pairs = append(pairs, formPair{"client_secret", u.cfg.ClientSecret})
		} else {
			encodedID := formEncodeValue(u.cfg.ClientID)
			encodedSecret := formEncodeValue(u.cfg.ClientSecret)
			credentials := base64.StdEncoding.EncodeToString([]byte(encodedID + ":" + encodedSecret))
			headers["authorization"] = "Basic " + credentials
			filtered := pairs[:0]
			for _, pair := range pairs {
				if pair.key != "client_id" {
					filtered = append(filtered, pair)
				}
			}
			pairs = filtered
		}
	}
	tokenData, err := u.fetchJSON(document.TokenEndpoint, http.MethodPost, headers, encodeFormPairs(pairs))
	if err != nil {
		return nil, err
	}
	idToken, accessToken, err := parseTokenResponse(tokenData)
	if err != nil {
		return nil, err
	}
	jwksData, err := u.fetchJSON(document.JWKSURI, http.MethodGet, nil, "")
	if err != nil {
		return nil, err
	}
	keys, err := parseJWKS(jwksData)
	if err != nil {
		return nil, err
	}
	claims, err := verifyIDToken(idToken, keys, u.cfg.Issuer, u.cfg.ClientID)
	if err != nil {
		return nil, err
	}
	payloadNonce, noncePresent := claims["nonce"].(string)
	subject, subjectOK := claims["sub"].(string)
	if !noncePresent || payloadNonce != nonce || !subjectOK || subject == "" {
		return nil, errors.New("invalid_identity")
	}
	if audience, ok := claims["aud"].([]any); ok && len(audience) > 1 {
		authorizedParty, _ := claims["azp"].(string)
		if authorizedParty != u.cfg.ClientID {
			return nil, errors.New("invalid_authorized_party")
		}
	}

	email := claims["email"]
	emailVerified := claims["email_verified"]
	name := claims["name"]
	emailMissing := !jsTruthy(email)
	nameMissing := !jsTruthy(name)
	if (emailMissing || nameMissing) && document.UserInfoEndpoint != "" && accessToken != "" {
		userinfo, userinfoErr := u.fetchUserInfo(document.UserInfoEndpoint, accessToken)
		if userinfoErr != nil {
			if emailMissing || emailVerified != true {
				return nil, userinfoErr
			}
		} else {
			if userinfo.Sub != subject {
				return nil, errors.New("invalid_userinfo")
			}
			if email == nil && userinfo.Email != nil {
				email = *userinfo.Email
			}
			if emailMissing {
				if userinfo.EmailVerified != nil {
					emailVerified = *userinfo.EmailVerified
				} else {
					emailVerified = nil
				}
			}
			if name == nil && userinfo.Name != nil {
				name = *userinfo.Name
			}
		}
	}
	if emailVerified != true {
		return nil, errors.New("email_unverified")
	}
	emailText, ok := email.(string)
	if !ok || !AllowedEmail(*u.cfg, emailText) {
		return nil, errors.New("email_not_allowed")
	}
	nameText := ""
	if text, ok := name.(string); ok {
		nameText = text
	}
	return &Identity{
		UserID: hash(u.cfg.Issuer) + ":" + subject,
		Email:  emailText,
		Name:   nameText,
	}, nil
}

type formPair struct {
	key   string
	value string
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func encodeFormPairs(pairs []formPair) string {
	var builder strings.Builder
	for index, pair := range pairs {
		if index > 0 {
			builder.WriteByte('&')
		}
		builder.WriteString(formEncodeValue(pair.key))
		builder.WriteByte('=')
		builder.WriteString(formEncodeValue(pair.value))
	}
	return builder.String()
}

// formEncodeValue matches the WHATWG application/x-www-form-urlencoded
// serializer used by URLSearchParams.
func formEncodeValue(value string) string {
	const upperhex = "0123456789ABCDEF"
	var builder strings.Builder
	for index := range len(value) {
		b := value[index]
		switch {
		case b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b >= '0' && b <= '9',
			b == '*', b == '-', b == '.', b == '_':
			builder.WriteByte(b)
		case b == ' ':
			builder.WriteByte('+')
		default:
			builder.WriteByte('%')
			builder.WriteByte(upperhex[b>>4])
			builder.WriteByte(upperhex[b&0x0f])
		}
	}
	return builder.String()
}

func parseTokenResponse(data []byte) (string, string, error) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return "", "", err
	}
	idToken, ok := raw["id_token"].(string)
	if !ok {
		return "", "", errors.New("invalid token response")
	}
	accessToken := ""
	if value, present := raw["access_token"]; present {
		text, ok := value.(string)
		if !ok {
			return "", "", errors.New("invalid token response")
		}
		accessToken = text
	}
	return idToken, accessToken, nil
}

func parseJWKS(data []byte) ([]map[string]any, error) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	value, ok := raw["keys"].([]any)
	if !ok {
		return nil, errors.New("invalid jwks")
	}
	keys := make([]map[string]any, 0, len(value))
	for _, entry := range value {
		key, ok := entry.(map[string]any)
		if !ok {
			return nil, errors.New("invalid jwks")
		}
		keys = append(keys, key)
	}
	return keys, nil
}

type userInfo struct {
	Sub           string
	Email         *string
	EmailVerified *bool
	Name          *string
}

func (u *UpstreamClient) fetchUserInfo(endpoint, accessToken string) (*userInfo, error) {
	data, err := u.fetchJSON(endpoint, http.MethodGet, map[string]string{"authorization": "Bearer " + accessToken}, "")
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	subject, ok := raw["sub"].(string)
	if !ok {
		return nil, errors.New("invalid userinfo")
	}
	info := &userInfo{Sub: subject}
	if value, present := raw["email"]; present {
		text, ok := value.(string)
		if !ok {
			return nil, errors.New("invalid userinfo")
		}
		info.Email = &text
	}
	if value, present := raw["email_verified"]; present {
		verified, ok := value.(bool)
		if !ok {
			return nil, errors.New("invalid userinfo")
		}
		info.EmailVerified = &verified
	}
	if value, present := raw["name"]; present {
		text, ok := value.(string)
		if !ok {
			return nil, errors.New("invalid userinfo")
		}
		info.Name = &text
	}
	return info, nil
}

func verifyIDToken(idToken string, keys []map[string]any, issuer, audience string) (map[string]any, error) {
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256", "ES256", "EdDSA"}),
		jwt.WithIssuer(issuer),
		jwt.WithAudience(audience),
		jwt.WithExpirationRequired(),
	)
	claims := jwt.MapClaims{}
	_, err := parser.ParseWithClaims(idToken, claims, func(token *jwt.Token) (any, error) {
		return findJWKKey(token, keys)
	})
	if err != nil {
		return nil, err
	}
	result := map[string]any(claims)
	if _, ok := result["iat"]; !ok {
		return nil, errors.New("missing iat claim")
	}
	if _, ok := result["sub"].(string); !ok {
		return nil, errors.New("missing sub claim")
	}
	return result, nil
}

func findJWKKey(token *jwt.Token, keys []map[string]any) (any, error) {
	kid, _ := token.Header["kid"].(string)
	algorithm, _ := token.Header["alg"].(string)
	for _, entry := range keys {
		if kid != "" {
			if keyID, _ := entry["kid"].(string); keyID != kid {
				continue
			}
		}
		if keyAlg, ok := entry["alg"].(string); ok && keyAlg != "" && keyAlg != algorithm {
			continue
		}
		if key, err := jwkPublicKey(entry); err == nil {
			return key, nil
		}
	}
	return nil, errors.New("no matching jwk")
}

func jwkPublicKey(entry map[string]any) (any, error) {
	kty, _ := entry["kty"].(string)
	switch kty {
	case "EC":
		crv, _ := entry["crv"].(string)
		if crv != "P-256" {
			return nil, errors.New("unsupported curve")
		}
		x, err := decodeJWKCoordinate(entry["x"])
		if err != nil {
			return nil, err
		}
		y, err := decodeJWKCoordinate(entry["y"])
		if err != nil {
			return nil, err
		}
		key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !key.Curve.IsOnCurve(key.X, key.Y) {
			return nil, errors.New("invalid ec key")
		}
		return key, nil
	case "RSA":
		n, err := decodeJWKCoordinate(entry["n"])
		if err != nil {
			return nil, err
		}
		e, err := decodeJWKCoordinate(entry["e"])
		if err != nil {
			return nil, err
		}
		exponent := 0
		for _, b := range e {
			exponent = exponent<<8 | int(b)
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent}, nil
	case "OKP":
		crv, _ := entry["crv"].(string)
		if crv != "Ed25519" {
			return nil, errors.New("unsupported curve")
		}
		x, err := decodeJWKCoordinate(entry["x"])
		if err != nil {
			return nil, err
		}
		if len(x) != ed25519.PublicKeySize {
			return nil, errors.New("invalid ed25519 key")
		}
		return ed25519.PublicKey(x), nil
	default:
		return nil, errors.New("unsupported kty")
	}
}

func decodeJWKCoordinate(value any) ([]byte, error) {
	text, ok := value.(string)
	if !ok {
		return nil, errors.New("invalid jwk")
	}
	return base64.RawURLEncoding.DecodeString(text)
}
