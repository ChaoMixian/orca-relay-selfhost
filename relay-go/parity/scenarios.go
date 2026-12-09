package parity

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

const (
	Secret           = "parity-admin-secret-0123456789abcdef"
	Email            = "admin@example.com"
	UserID           = "admin"
	ClientID         = "orca-desktop"
	Redirect         = "http://127.0.0.1:5555/auth/callback"
	Verifier         = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
	Nonce            = "parity-nonce-1"
	State            = "parity-state-1"
	Profile          = "parity-profile-1"
	UpstreamClientID = "parity-upstream-client"
)

// BaseVars returns the deterministic inputs shared by every scenario.
func BaseVars() map[string]string {
	sum := sha256.Sum256([]byte(Verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index)
	}
	keySum := sha256.Sum256(key)
	return map[string]string{
		"verifier":  Verifier,
		"challenge": challenge,
		"nonce":     Nonce,
		"state":     State,
		"profile":   Profile,
		"redirect":  Redirect,
		"client_id": ClientID,
		"secret":    Secret,
		"email":     Email,
		"username":  UserID,
		"host_key":  base64.StdEncoding.EncodeToString(key),
		"host_id":   base64.RawURLEncoding.EncodeToString(keySum[:])[:16],
	}
}

func authorizeQuery(vars map[string]string) string {
	values := url.Values{}
	values.Set("client_id", vars["client_id"])
	values.Set("response_type", "code")
	values.Set("redirect_uri", vars["redirect"])
	values.Set("nonce", vars["nonce"])
	values.Set("state", vars["state"])
	values.Set("code_challenge", vars["challenge"])
	values.Set("code_challenge_method", "S256")
	values.Set("local_profile_id", vars["profile"])
	return values.Encode()
}

func authorizePath(vars map[string]string, overrides map[string]string) string {
	values := url.Values{}
	values.Set("client_id", vars["client_id"])
	values.Set("response_type", "code")
	values.Set("redirect_uri", vars["redirect"])
	values.Set("nonce", vars["nonce"])
	values.Set("state", vars["state"])
	values.Set("code_challenge", vars["challenge"])
	values.Set("code_challenge_method", "S256")
	values.Set("local_profile_id", vars["profile"])
	for key, value := range overrides {
		if value == "" {
			values.Del(key)
		} else {
			values.Set(key, value)
		}
	}
	return "/v1/desktop/auth/authorize?" + values.Encode()
}

func jsonHeaders() map[string]string {
	return map[string]string{"Content-Type": "application/json"}
}

func formHeaders() map[string]string {
	return map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
}

func bearerStep(name, path, tokenKey string) Step {
	return Step{
		Name:    name,
		Method:  "POST",
		Path:    path,
		Headers: map[string]string{"Authorization": "Bearer {{" + tokenKey + "}}"},
	}
}

func SessionBody(vars map[string]string) string {
	return fmt.Sprintf(`{"code":"{{%s}}","codeVerifier":"%s","nonce":"%s","state":"%s","redirectUri":"%s","localProfileId":"%s"}`,
		"session_code", vars["verifier"], vars["nonce"], vars["state"], vars["redirect"], vars["profile"])
}

// Scenarios returns all parity scenarios. Mode selects the server
// configuration: "secret" is admin-secret login without upstream OIDC,
// "upstream" adds a fake OIDC provider and enables the retained secret login.
func Scenarios() []Scenario {
	vars := BaseVars()
	authPath := authorizePath(vars, nil)
	var scenarios []Scenario

	health := Scenario{Name: "health-and-discovery", Mode: "secret", Steps: []Step{
		{Name: "healthz", Method: "GET", Path: "/healthz"},
		{Name: "jwks", Method: "GET", Path: "/.well-known/jwks.json"},
		{Name: "unknown-route", Method: "GET", Path: "/nope"},
		{Name: "wrong-method", Method: "POST", Path: "/healthz"},
	}}
	scenarios = append(scenarios, health)

	login := Scenario{Name: "authorize-secret-login", Mode: "secret", Steps: []Step{
		{Name: "authorize-page", Method: "GET", Path: authPath, Headers: map[string]string{"X-Forwarded-For": "10.0.0.1"}},
		{Name: "authorize-wrong-client", Method: "GET", Path: authorizePath(vars, map[string]string{"client_id": "wrong"}), Headers: map[string]string{"X-Forwarded-For": "10.0.0.1"}},
		{Name: "authorize-bad-redirect", Method: "GET", Path: authorizePath(vars, map[string]string{"redirect_uri": "https://example.com/auth/callback"}), Headers: map[string]string{"X-Forwarded-For": "10.0.0.1"}},
		{Name: "authorize-bad-challenge", Method: "GET", Path: authorizePath(vars, map[string]string{"code_challenge": "short"}), Headers: map[string]string{"X-Forwarded-For": "10.0.0.1"}},
		{Name: "authorize-post-wrong-secret", Method: "POST", Path: authPath, Headers: formHeaders(), Body: "secret=wrong"},
		{Name: "authorize-post", Method: "POST", Path: authPath, Headers: formHeaders(), Body: "secret={{secret}}", Captures: map[string]string{"session_code": "location.query.code"}},
		{Name: "session", Method: "POST", Path: "/v1/desktop/auth/session", Headers: jsonHeaders(), Body: SessionBody(vars), Captures: map[string]string{"access1": "json:accessToken", "refresh1": "json:refreshToken"}},
		{Name: "capabilities", Method: "POST", Path: "/v1/desktop/auth/capabilities", Headers: map[string]string{"Authorization": "Bearer {{access1}}"}},
		{Name: "org-with-token", Method: "POST", Path: "/v1/desktop/auth/org", Headers: map[string]string{"Authorization": "Bearer {{access1}}"}},
		{Name: "org-without-token", Method: "POST", Path: "/v1/desktop/auth/org"},
		{Name: "relay-token", Method: "POST", Path: "/v1/desktop/auth/relay-token", Headers: map[string]string{"Authorization": "Bearer {{access1}}", "Content-Type": "application/json"}, Body: `{"relayHostId":"{{host_id}}","hostPublicKeyB64":"{{host_key}}"}`},
		{Name: "relay-token-wrong-host", Method: "POST", Path: "/v1/desktop/auth/relay-token", Headers: map[string]string{"Authorization": "Bearer {{access1}}", "Content-Type": "application/json"}, Body: `{"relayHostId":"AAAAAAAAAAAAAAAA","hostPublicKeyB64":"{{host_key}}"}`},
		{Name: "relay-token-bad-key", Method: "POST", Path: "/v1/desktop/auth/relay-token", Headers: map[string]string{"Authorization": "Bearer {{access1}}", "Content-Type": "application/json"}, Body: `{"relayHostId":"{{host_id}}","hostPublicKeyB64":"not-a-key"}`},
		{Name: "relay-token-no-auth", Method: "POST", Path: "/v1/desktop/auth/relay-token", Headers: jsonHeaders(), Body: `{"relayHostId":"{{host_id}}","hostPublicKeyB64":"{{host_key}}"}`},
		{Name: "connector-token", Method: "POST", Path: "/v1/desktop/auth/connector-token", Headers: map[string]string{"Authorization": "Bearer {{access1}}"}},
		{Name: "connector-token-no-auth", Method: "POST", Path: "/v1/desktop/auth/connector-token"},
		{Name: "authorize-again", Method: "GET", Path: authPath},
		{Name: "authorize-again-post", Method: "POST", Path: authPath, Headers: formHeaders(), Body: "secret={{secret}}", Captures: map[string]string{"session_code": "location.query.code"}},
		{Name: "session-wrong-verifier", Method: "POST", Path: "/v1/desktop/auth/session", Headers: jsonHeaders(), Body: `{"code":"{{session_code}}","codeVerifier":"` + strings.Repeat("Z", 43) + `","nonce":"{{nonce}}","state":"{{state}}","redirectUri":"{{redirect}}","localProfileId":"{{profile}}"}`},
		{Name: "authorize-third", Method: "GET", Path: authPath},
		{Name: "authorize-third-post", Method: "POST", Path: authPath, Headers: formHeaders(), Body: "secret={{secret}}", Captures: map[string]string{"session_code": "location.query.code"}},
		{Name: "session-third", Method: "POST", Path: "/v1/desktop/auth/session", Headers: jsonHeaders(), Body: SessionBody(vars), Captures: map[string]string{"access3": "json:accessToken", "refresh3": "json:refreshToken"}},
		{Name: "refresh", Method: "POST", Path: "/v1/desktop/auth/refresh", Headers: jsonHeaders(), Body: `{"refreshToken":"{{refresh3}}"}`, Captures: map[string]string{"access4": "json:accessToken", "refresh4": "json:refreshToken"}},
		{Name: "refresh-grace", Method: "POST", Path: "/v1/desktop/auth/refresh", Headers: jsonHeaders(), Body: `{"refreshToken":"{{refresh3}}"}`, Captures: map[string]string{"refresh5": "json:refreshToken"}},
		{Name: "capabilities-after-refresh", Method: "POST", Path: "/v1/desktop/auth/capabilities", Headers: map[string]string{"Authorization": "Bearer {{access3}}"}},
		{Name: "profile", Method: "POST", Path: "/v1/desktop/auth/profile", Headers: map[string]string{"Authorization": "Bearer {{access4}}", "Content-Type": "application/json"}, Body: `{"refreshToken":"{{refresh4}}"}`, Captures: map[string]string{"access6": "json:accessToken", "refresh6": "json:refreshToken"}},
		{Name: "profile-org", Method: "POST", Path: "/v1/desktop/auth/profile", Headers: map[string]string{"Authorization": "Bearer {{access4}}", "Content-Type": "application/json"}, Body: `{"refreshToken":"{{refresh4}}","orgId":"org-1"}`},
		{Name: "profile-no-auth", Method: "POST", Path: "/v1/desktop/auth/profile", Headers: jsonHeaders(), Body: `{"refreshToken":"{{refresh4}}"}`},
		{Name: "profile-bad-refresh", Method: "POST", Path: "/v1/desktop/auth/profile", Headers: map[string]string{"Authorization": "Bearer {{access4}}", "Content-Type": "application/json"}, Body: `{"refreshToken":"not-a-token"}`},
		{Name: "logout", Method: "POST", Path: "/v1/desktop/auth/logout", Headers: map[string]string{"Authorization": "Bearer {{access6}}", "Content-Type": "application/json"}, Body: `{"refreshToken":"{{refresh6}}"}`},
		{Name: "capabilities-after-logout", Method: "POST", Path: "/v1/desktop/auth/capabilities", Headers: map[string]string{"Authorization": "Bearer {{access6}}"}},
		{Name: "refresh-after-logout", Method: "POST", Path: "/v1/desktop/auth/refresh", Headers: jsonHeaders(), Body: `{"refreshToken":"{{refresh6}}"}`},
		{Name: "refresh-garbage", Method: "POST", Path: "/v1/desktop/auth/refresh", Headers: jsonHeaders(), Body: `{"refreshToken":"garbage"}`},
		{Name: "session-malformed", Method: "POST", Path: "/v1/desktop/auth/session", Headers: jsonHeaders(), Body: `{`},
		{Name: "session-no-body", Method: "POST", Path: "/v1/desktop/auth/session"},
		{Name: "refresh-malformed", Method: "POST", Path: "/v1/desktop/auth/refresh", Headers: jsonHeaders(), Body: `{"refreshToken":42}`},
		{Name: "capabilities-malformed-auth", Method: "POST", Path: "/v1/desktop/auth/capabilities", Headers: map[string]string{"Authorization": "Bearer"}},
		{Name: "logout-no-auth", Method: "POST", Path: "/v1/desktop/auth/logout", Headers: jsonHeaders(), Body: `{"refreshToken":"x"}`},
	}}
	scenarios = append(scenarios, login)

	serverSignIn := Scenario{Name: "server-sign-in", Mode: "secret", Steps: []Step{
		{Name: "client-known", Method: "GET", Path: "/v1/desktop/auth/clients/orca-desktop"},
		{Name: "client-server", Method: "GET", Path: "/v1/desktop/auth/clients/orca-server"},
		{Name: "client-unknown", Method: "GET", Path: "/v1/desktop/auth/clients/unknown"},
		{Name: "request", Method: "POST", Path: "/v1/server-sign-in/requests", Headers: map[string]string{"Content-Type": "application/json", "X-Forwarded-For": "10.0.0.2"}, Body: `{"clientId":"orca-desktop","scope":"openid","codeChallenge":"{{challenge}}","codeChallengeMethod":"S256","state":"{{state}}","nonce":"{{nonce}}","localProfileId":"{{profile}}","machineLabel":"parity machine","machinePlatform":"linux"}`, Captures: map[string]string{"request1": "json:requestId", "claim1": "json:claimToken"}},
		{Name: "poll-pending", Method: "POST", Path: "/v1/server-sign-in/requests/poll", Headers: map[string]string{"Content-Type": "application/json", "X-Forwarded-For": "10.0.0.2"}, Body: `{"requestId":"{{request1}}","claimToken":"{{claim1}}"}`},
		{Name: "close", Method: "POST", Path: "/v1/server-sign-in/requests/close", Headers: map[string]string{"Content-Type": "application/json", "X-Forwarded-For": "10.0.0.2"}, Body: `{"requestId":"{{request1}}","claimToken":"{{claim1}}"}`},
		{Name: "poll-closed", Method: "POST", Path: "/v1/server-sign-in/requests/poll", Headers: map[string]string{"Content-Type": "application/json", "X-Forwarded-For": "10.0.0.2"}, Body: `{"requestId":"{{request1}}","claimToken":"{{claim1}}"}`},
		{Name: "request-approve", Method: "POST", Path: "/v1/server-sign-in/requests", Headers: map[string]string{"Content-Type": "application/json", "X-Forwarded-For": "10.0.0.2"}, Body: `{"clientId":"orca-server","scope":"openid","codeChallenge":"{{challenge}}","codeChallengeMethod":"S256","state":"{{state}}","nonce":"{{nonce}}","localProfileId":"{{profile}}","machineLabel":"parity machine","machinePlatform":"darwin"}`, Captures: map[string]string{"request2": "json:requestId", "claim2": "json:claimToken"}},
		{Name: "approve-page", Method: "GET", Path: "/v1/server-sign-in/approve?request={{request2}}", Headers: map[string]string{"X-Forwarded-For": "10.0.0.2"}},
		{Name: "approve-wrong-secret", Method: "POST", Path: "/v1/server-sign-in/approve", Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-For": "10.0.0.2"}, Body: "request={{request2}}&secret=nope&action=approve"},
		{Name: "approve", Method: "POST", Path: "/v1/server-sign-in/approve", Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-For": "10.0.0.2"}, Body: "request={{request2}}&secret={{secret}}&action=approve"},
		{Name: "approve-page-again", Method: "GET", Path: "/v1/server-sign-in/approve?request={{request2}}"},
		{Name: "poll-approved", Method: "POST", Path: "/v1/server-sign-in/requests/poll", Headers: map[string]string{"Content-Type": "application/json", "X-Forwarded-For": "10.0.0.2"}, Body: `{"requestId":"{{request2}}","claimToken":"{{claim2}}"}`, Captures: map[string]string{"signin_code": "json:code"}},
		{Name: "signin-session", Method: "POST", Path: "/v1/desktop/auth/session", Headers: jsonHeaders(), Body: `{"code":"{{signin_code}}","codeVerifier":"{{verifier}}","nonce":"{{nonce}}","state":"{{state}}","redirectUri":"{{issuer}}/v1/desktop/auth/server-sign-in/code","localProfileId":"{{profile}}"}`},
		{Name: "request-deny", Method: "POST", Path: "/v1/server-sign-in/requests", Headers: map[string]string{"Content-Type": "application/json", "X-Forwarded-For": "10.0.0.2"}, Body: `{"clientId":"orca-desktop","scope":"openid","codeChallenge":"{{challenge}}","codeChallengeMethod":"S256","state":"{{state}}","nonce":"{{nonce}}","localProfileId":"{{profile}}","machineLabel":"deny machine","machinePlatform":"linux"}`, Captures: map[string]string{"request3": "json:requestId", "claim3": "json:claimToken"}},
		{Name: "deny", Method: "POST", Path: "/v1/server-sign-in/approve", Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-For": "10.0.0.2"}, Body: "request={{request3}}&secret={{secret}}&action=deny"},
		{Name: "poll-denied", Method: "POST", Path: "/v1/server-sign-in/requests/poll", Headers: map[string]string{"Content-Type": "application/json", "X-Forwarded-For": "10.0.0.2"}, Body: `{"requestId":"{{request3}}","claimToken":"{{claim3}}"}`},
		{Name: "approve-unknown", Method: "GET", Path: "/v1/server-sign-in/approve?request=unknown"},
		{Name: "request-invalid", Method: "POST", Path: "/v1/server-sign-in/requests", Headers: jsonHeaders(), Body: `{}`},
		{Name: "request-wrong-client", Method: "POST", Path: "/v1/server-sign-in/requests", Headers: jsonHeaders(), Body: `{"clientId":"other","scope":"openid","codeChallenge":"{{challenge}}","codeChallengeMethod":"S256","state":"{{state}}","nonce":"{{nonce}}","localProfileId":"{{profile}}","machineLabel":"m","machinePlatform":"linux"}`},
		{Name: "poll-unknown", Method: "POST", Path: "/v1/server-sign-in/requests/poll", Headers: jsonHeaders(), Body: `{"requestId":"{{request3}}","claimToken":"{{claim1}}"}`},
		{Name: "code-page", Method: "GET", Path: "/v1/desktop/auth/server-sign-in/code"},
	}}
	scenarios = append(scenarios, serverSignIn)

	big := strings.Repeat("x", 9000)
	limits := Scenario{Name: "body-limits-and-malformed", Mode: "secret", Steps: []Step{
		{Name: "session-too-large", Method: "POST", Path: "/v1/desktop/auth/session", Headers: jsonHeaders(), Body: `{"code":"` + big + `"}`},
		{Name: "refresh-too-large", Method: "POST", Path: "/v1/desktop/auth/refresh", Headers: jsonHeaders(), Body: `{"refreshToken":"` + big + `"}`},
		{Name: "session-bad-json", Method: "POST", Path: "/v1/desktop/auth/session", Headers: jsonHeaders(), Body: `<not json>`},
		{Name: "session-array", Method: "POST", Path: "/v1/desktop/auth/session", Headers: jsonHeaders(), Body: `[]`},
		{Name: "refresh-null", Method: "POST", Path: "/v1/desktop/auth/refresh", Headers: jsonHeaders(), Body: `null`},
		{Name: "authorize-missing-params", Method: "GET", Path: "/v1/desktop/auth/authorize"},
		{Name: "authorize-post-missing-params", Method: "POST", Path: "/v1/desktop/auth/authorize", Headers: formHeaders(), Body: "secret={{secret}}"},
	}}
	scenarios = append(scenarios, limits)

	rateSteps := []Step{}
	for index := range 10 {
		rateSteps = append(rateSteps, Step{
			Name:    fmt.Sprintf("wrong-secret-%d", index+1),
			Method:  "POST",
			Path:    authPath,
			Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-For": "10.9.9.9"},
			Body:    "secret=wrong",
		})
	}
	rateSteps = append(rateSteps, Step{
		Name:    "rate-limited",
		Method:  "POST",
		Path:    authPath,
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-For": "10.9.9.9"},
		Body:    "secret=wrong",
	})
	scenarios = append(scenarios, Scenario{Name: "rate-limit", Mode: "secret", Steps: rateSteps})

	upstream := []Step{
		{Name: "upstream-authorize", Method: "GET", Path: authPath, Headers: map[string]string{"X-Forwarded-For": "10.0.1.1"}, Captures: map[string]string{"up_state": "location.query.state", "up_nonce": "location.query.nonce"}},
		{Name: "upstream-callback", Method: "GET", Path: "/v1/desktop/auth/upstream/callback?state={{up_state}}&code=code.{{up_nonce}}", Captures: map[string]string{"up_code": "location.query.code"}},
		{Name: "upstream-session", Method: "POST", Path: "/v1/desktop/auth/session", Headers: jsonHeaders(), Body: SessionBody(vars)},
		{Name: "upstream-authorize-second", Method: "GET", Path: authPath, Headers: map[string]string{"X-Forwarded-For": "10.0.1.1"}, Captures: map[string]string{"up_state2": "location.query.state"}},
		{Name: "upstream-callback-denied", Method: "GET", Path: "/v1/desktop/auth/upstream/callback?state={{up_state2}}&error=access_denied"},
		{Name: "upstream-callback-bad-state", Method: "GET", Path: "/v1/desktop/auth/upstream/callback?state=unknown&code=x"},
		{Name: "upstream-secret-login-page", Method: "GET", Path: authPath + "&secret_login=true"},
		{Name: "upstream-secret-login-post", Method: "POST", Path: authPath, Headers: formHeaders(), Body: "secret={{secret}}", Captures: map[string]string{"up_code": "location.query.code"}},
		{Name: "upstream-secret-session", Method: "POST", Path: "/v1/desktop/auth/session", Headers: jsonHeaders(), Body: SessionBody(vars)},
		{Name: "upstream-secret-wrong", Method: "POST", Path: authPath, Headers: formHeaders(), Body: "secret=nope"},
		{Name: "upstream-invalid-query", Method: "GET", Path: authorizePath(vars, map[string]string{"client_id": "wrong"})},
	}
	scenarios = append(scenarios, Scenario{Name: "upstream-oidc", Mode: "upstream", Steps: upstream})

	return scenarios
}
