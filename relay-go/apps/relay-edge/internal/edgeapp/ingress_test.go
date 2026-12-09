package edgeapp

import (
	"net/http"
	"strings"
	"testing"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func TestParseIPAndCIDR(t *testing.T) {
	cidrTexts := []string{"34.96.0.0/20", "2001:db8::/32", "10.0.0.1/32"}
	cidrs := make([]Cidr, 0, len(cidrTexts))
	for _, text := range cidrTexts {
		parsed, ok := parseCidr(text)
		if !ok {
			t.Fatalf("parseCidr(%q) failed", text)
		}
		cidrs = append(cidrs, parsed)
	}
	cases := map[string]bool{
		"34.96.15.255":     true,
		"34.96.16.0":       false,
		"10.0.0.1":         true,
		"2001:DB8:ffff::1": true,
		"2001:db9::1":      false,
		"::ffff:34.96.0.1": false,
	}
	for text, expected := range cases {
		if actual := inCidrs(text, cidrs); actual != expected {
			t.Errorf("inCidrs(%q) = %v, want %v", text, actual, expected)
		}
	}
	for _, bad := range []string{"", "1.2.3", "256.1.1.1", "1::2::3", "1:2:3:4:5:6:7:8:9", "g::1", "1:2:3:4:5:6:7::8"} {
		if _, _, ok := parseIP(bad); ok {
			t.Errorf("parseIP(%q) accepted", bad)
		}
	}
	if v6, value, ok := parseIP("::"); !ok || !v6 || value != [16]byte{} {
		t.Errorf("parseIP(::) = %v %v %v", v6, value, ok)
	}
	if _, ok := parseCidr("34.96.0.0/x"); ok {
		t.Error("parseCidr accepted a non-numeric prefix")
	}
}

func TestSourceKeyIPv6Uses64(t *testing.T) {
	if got := sourceKey(map[string]string{"cf-connecting-ip": "2001:0DB8:0001:0002:aaaa:bbbb:cccc:dddd"}, nil); got != "2001:db8:1:2::/64" {
		t.Errorf("sourceKey = %q", got)
	}
	if got := sourceKey(map[string]string{"cf-connecting-ip": "203.0.113.1"}, nil); got != "203.0.113.1" {
		t.Errorf("sourceKey = %q", got)
	}
}

func TestIngressSignedHeader(t *testing.T) {
	secret := strings.Repeat("a", 40)
	other := strings.Repeat("b", 40)
	claim := relaycontract.IngressClaim{Name: "cn", Origin: "https://cn.relay.example", ClientIP: "198.51.100.7"}
	now := nowMs()
	header := relaycontract.SignIngressHeader(secret, claim, now)
	config := &EdgeConfig{IngressSecrets: []string{secret}, IngressToken: IngressTokenConfig{}}
	if ingress := readIngress(config, map[string]string{relaycontract.INGRESS_HEADER: header}); ingress == nil || ingress.ClientIP != claim.ClientIP || ingress.Origin != claim.Origin {
		t.Fatalf("valid header refused: %+v", ingress)
	}
	wrong := &EdgeConfig{IngressSecrets: []string{other}, IngressToken: IngressTokenConfig{}}
	if readIngress(wrong, map[string]string{relaycontract.INGRESS_HEADER: header}) != nil {
		t.Error("wrong secret accepted")
	}
	if readIngress(config, map[string]string{relaycontract.INGRESS_HEADER: strings.Replace(header, "198.51.100.7", "198.51.100.8", 1)}) != nil {
		t.Error("edited client ip accepted")
	}
}

func TestReadIngressTokenMode(t *testing.T) {
	token := strings.Repeat("t", 40)
	config := &EdgeConfig{IngressToken: IngressTokenConfig{
		Tokens: []string{token}, Origins: []string{"https://cn.relay.example"},
		SourceCIDRs: mustCIDRs(t, "34.96.0.0/20"),
	}}
	headers := map[string]string{
		relaycontract.INGRESS_HEADER: "v1s cn https://cn.relay.example " + token,
		"cf-connecting-ip":           "34.96.3.9",
		"x-orca-client-ip":           "198.51.100.7",
		"x-orca-client-country":      "CN",
	}
	ingress := readIngress(config, headers)
	if ingress == nil || ingress.ClientIP != "198.51.100.7" || ingress.Country != "CN" {
		t.Fatalf("valid token header refused: %+v", ingress)
	}
	for name, mutate := range map[string]func(map[string]string){
		"wrong_token": func(h map[string]string) {
			h[relaycontract.INGRESS_HEADER] = "v1s cn https://cn.relay.example " + strings.Repeat("x", 40)
		},
		"wrong_origin": func(h map[string]string) {
			h[relaycontract.INGRESS_HEADER] = "v1s cn https://evil.example " + token
		},
		"extra": func(h map[string]string) {
			h[relaycontract.INGRESS_HEADER] += " extra"
		},
		"client_ip": func(h map[string]string) { h["x-orca-client-ip"] = "" },
		"client_ip_list": func(h map[string]string) {
			h["x-orca-client-ip"] = "198.51.100.7, 203.0.113.5"
		},
		"outside_source": func(h map[string]string) { h["cf-connecting-ip"] = "203.0.113.1" },
	} {
		copied := map[string]string{}
		for key, value := range headers {
			copied[key] = value
		}
		mutate(copied)
		if readIngress(config, copied) != nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func mustCIDRs(t *testing.T, texts ...string) []Cidr {
	t.Helper()
	out := make([]Cidr, 0, len(texts))
	for _, text := range texts {
		parsed, ok := parseCidr(text)
		if !ok {
			t.Fatalf("cidr %q", text)
		}
		out = append(out, parsed)
	}
	return out
}

func TestRouterIngressRejectedAndAdminOrder(t *testing.T) {
	keys := newTestKeys(t)
	token := strings.Repeat("t", 40)
	env := &Env{
		Backend: backendObject, SpikeDebug: "1", CellID: "edge",
		Jwks: `{"keys":[]}`, JWTAudience: testAudience,
		PingInterval: 30000, Silence: 75000, OrphanGrace: 30000,
		IngressTokens: token, IngressOrigins: "https://cn.relay.example",
		IngressSourceCIDRs: "34.96.0.0/20",
		AdminSigningKey:    testKey, AdminIssuer: testAdminIssuer,
		Logf: func(string, ...any) {},
	}
	_ = keys
	NewRegistry(env)
	t.Cleanup(env.Objects.Close)
	server := newTestServer(t, env)
	headers := map[string]string{
		"cf-connecting-ip":           "34.96.3.9",
		relaycontract.INGRESS_HEADER: "v1s cn https://cn.relay.example " + strings.Repeat("x", 40),
		"x-orca-client-ip":           "198.51.100.7",
	}
	response := doRequest(t, http.MethodGet, server.URL+"/__spike/host/AAAAAAAAAAAAAAAA", headers, "")
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
	// Admin calls are matched before the range rule; unsigned is 401, not 403.
	response = doRequest(t, http.MethodPost, server.URL+"/__admin/assign", headers, "{}")
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin status = %d, want 401", response.StatusCode)
	}
}

func TestEdgeConfigIngressProblems(t *testing.T) {
	token := strings.Repeat("t", 40)
	base := func() *Env {
		return &Env{
			Backend: backendSpike, SpikeDebug: "1", Jwks: `{"keys":[]}`, JWTAudience: testAudience,
			PingInterval: 30000, Silence: 75000, OrphanGrace: 30000,
			IngressTokens: token, IngressOrigins: "https://cn.relay.example",
			IngressSourceCIDRs: "34.96.0.0/20", Logf: func(string, ...any) {},
		}
	}
	cases := []struct {
		name    string
		mutate  func(*Env)
		problem string
	}{
		{"partial", func(env *Env) { env.IngressOrigins = "" }, "token_mode_partial"},
		{"short token", func(env *Env) { env.IngressTokens = "short" }, "token_too_short"},
		{"bad origin", func(env *Env) { env.IngressOrigins = "https://cn.relay.example/" }, "origin_invalid"},
		{"bad cidr", func(env *Env) { env.IngressSourceCIDRs = "34.96.0.0/33" }, "cidr_invalid"},
		{"broad cidr", func(env *Env) { env.IngressSourceCIDRs = "34.0.0.0/7" }, "cidr_too_broad"},
		{"short secret", func(env *Env) { env.IngressSecrets = "short" }, "secret_too_short"},
	}
	for _, testCase := range cases {
		env := base()
		testCase.mutate(env)
		config, err := env.EdgeConfig()
		if err != nil {
			t.Fatalf("%s: %v", testCase.name, err)
		}
		found := false
		for _, problem := range config.IngressProblems {
			if problem == testCase.problem {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: problems = %v, want %s", testCase.name, config.IngressProblems, testCase.problem)
		}
	}
}
