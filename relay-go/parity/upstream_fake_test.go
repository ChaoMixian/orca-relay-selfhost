package parity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeProvider is a minimal HTTPS OpenID Connect provider used to exercise the
// upstream callback path. It only implements the endpoints relay-auth calls:
// discovery, JWKS and the token endpoint.
type fakeProvider struct {
	URL      string
	CertFile string
	server   *http.Server
	listener net.Listener
	key      *ecdsa.PrivateKey
	kid      string
}

func startFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate provider key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "parity-upstream"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certFile := filepath.Join(t.TempDir(), "upstream.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPair, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	provider := &fakeProvider{key: key, kid: "parity-upstream-key", listener: listener, CertFile: certFile}
	provider.URL = "https://" + listener.Addr().String()
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", provider.discovery)
	mux.HandleFunc("/jwks", provider.jwks)
	mux.HandleFunc("/token", provider.token)
	mux.HandleFunc("/userinfo", provider.userinfo)
	provider.server = &http.Server{Handler: mux}
	tlsListener := tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{keyPair}, MinVersion: tls.VersionTLS12})
	go provider.server.Serve(tlsListener)
	t.Cleanup(func() {
		provider.server.Close()
	})
	return provider
}

func (p *fakeProvider) discovery(w http.ResponseWriter, r *http.Request) {
	writeProviderJSON(w, map[string]any{
		"issuer":                 p.URL,
		"authorization_endpoint": p.URL + "/authorize",
		"token_endpoint":         p.URL + "/token",
		"jwks_uri":               p.URL + "/jwks",
		"userinfo_endpoint":      p.URL + "/userinfo",
	})
}

func (p *fakeProvider) jwks(w http.ResponseWriter, r *http.Request) {
	coordinates := p.coordinates()
	writeProviderJSON(w, map[string]any{"keys": []any{map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   coordinates[0],
		"y":   coordinates[1],
		"kid": p.kid,
		"alg": "ES256",
		"use": "sig",
	}}})
}

func (p *fakeProvider) coordinates() [2]string {
	encode := func(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }
	return [2]string{encode(p.key.X.FillBytes(make([]byte, 32))), encode(p.key.Y.FillBytes(make([]byte, 32)))}
}

func (p *fakeProvider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	code := r.Form.Get("code")
	nonce := strings.TrimPrefix(code, "code.")
	if nonce == code || nonce == "" {
		http.Error(w, "bad code", http.StatusBadRequest)
		return
	}
	now := time.Now().Unix()
	claims := map[string]any{
		"iss":            p.URL,
		"aud":            UpstreamClientID,
		"sub":            "parity-user",
		"iat":            now,
		"exp":            now + 300,
		"nonce":          nonce,
		"email":          "parity@example.com",
		"email_verified": true,
		"name":           "Parity User",
	}
	token, err := p.sign(claims)
	if err != nil {
		http.Error(w, "sign failed", http.StatusInternalServerError)
		return
	}
	writeProviderJSON(w, map[string]any{"id_token": token, "access_token": "provider-access-token", "token_type": "Bearer"})
}

func (p *fakeProvider) userinfo(w http.ResponseWriter, r *http.Request) {
	writeProviderJSON(w, map[string]any{
		"sub":            "parity-user",
		"email":          "parity@example.com",
		"email_verified": true,
		"name":           "Parity User",
	})
}

func (p *fakeProvider) sign(claims map[string]any) (string, error) {
	header := map[string]any{"alg": "ES256", "kid": p.kid, "typ": "JWT"}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encode := base64.RawURLEncoding.EncodeToString
	unsigned := encode(headerJSON) + "." + encode(claimsJSON)
	digest := sha256.Sum256([]byte(unsigned))
	r, s, err := ecdsa.Sign(rand.Reader, p.key, digest[:])
	if err != nil {
		return "", err
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return unsigned + "." + encode(signature), nil
}

func writeProviderJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	data, err := json.Marshal(value)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write(data)
}
