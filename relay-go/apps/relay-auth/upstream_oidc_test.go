package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestAuthenticatesUpstreamUsersAndRejectsInvalidIdentityTokensAndState(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	publicKey := publicJWK(&key.PublicKey)
	jwk := map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   publicKey.X,
		"y":   publicKey.Y,
		"kid": "provider",
		"alg": "ES256",
	}

	var mu sync.Mutex
	issuer := ""
	nonce := ""
	variant := "valid"
	setIssuer := func(value string) { mu.Lock(); issuer = value; mu.Unlock() }
	setNonce := func(value string) { mu.Lock(); nonce = value; mu.Unlock() }
	setVariant := func(value string) { mu.Lock(); variant = value; mu.Unlock() }
	snapshot := func() (string, string, string) {
		mu.Lock()
		defer mu.Unlock()
		return issuer, nonce, variant
	}

	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		currentIssuer, currentNonce, currentVariant := snapshot()
		base := strings.TrimSuffix(currentIssuer, "/")
		w.Header().Set("content-type", "application/json")
		switch r.URL.Path {
		case "/realms/orca/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 currentIssuer,
				"authorization_endpoint": base + "/authorize",
				"token_endpoint":         base + "/token",
				"jwks_uri":               base + "/keys",
				"userinfo_endpoint":      base + "/userinfo",
			})
		case "/realms/orca/keys":
			json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
		case "/realms/orca/userinfo":
			if strings.Contains(currentVariant, "userinfo_failure") {
				w.WriteHeader(http.StatusServiceUnavailable)
				w.Write([]byte("{}"))
				return
			}
			body := map[string]any{"sub": "alice", "email": "alice@example.com"}
			if currentVariant == "userinfo_verified" {
				body["email_verified"] = true
			}
			json.NewEncoder(w).Encode(body)
		case "/realms/orca/token":
			claims := jwt.MapClaims{
				"sub": "alice",
				"iat": time.Now().Unix(),
				"exp": time.Now().Unix() + 300,
			}
			switch {
			case currentVariant == "issuer":
				claims["iss"] = "https://wrong.example"
			default:
				claims["iss"] = currentIssuer
			}
			switch {
			case currentVariant == "audience":
				claims["aud"] = "wrong"
			case strings.HasPrefix(currentVariant, "multi_"):
				claims["aud"] = []string{"desktop-provider", "another"}
			default:
				claims["aud"] = "desktop-provider"
			}
			if currentVariant == "multi_correct_azp" {
				claims["azp"] = "desktop-provider"
			} else if currentVariant == "multi_wrong_azp" {
				claims["azp"] = "wrong"
			}
			if currentVariant == "nonce" {
				claims["nonce"] = "wrong"
			} else {
				claims["nonce"] = currentNonce
			}
			var email any
			switch {
			case strings.HasPrefix(currentVariant, "userinfo_"):
				email = nil
			case currentVariant == "email":
				email = "other@example.com"
			case currentVariant == "domain":
				email = "alice@wrong.test"
			case currentVariant == "unicode":
				email = "alice@\u212aelvin.test"
			default:
				email = "alice@example.com"
			}
			if email != nil {
				claims["email"] = email
			}
			if strings.Contains(currentVariant, "userinfo_failure") {
				// no display name
			} else {
				claims["name"] = "Alice"
			}
			switch currentVariant {
			case "missing_verified":
			case "string_verified":
				claims["email_verified"] = "false"
			case "unverified":
				claims["email_verified"] = false
			default:
				claims["email_verified"] = true
			}
			if currentVariant == "expired" {
				claims["exp"] = time.Now().Unix() - 1
			}
			idToken := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
			idToken.Header["kid"] = "provider"
			signed, signErr := idToken.SignedString(key)
			if signErr != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if currentVariant == "none" {
				parts := strings.Split(signed, ".")
				header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
				signed = header + "." + parts[1] + "."
			}
			json.NewEncoder(w).Encode(map[string]any{"id_token": signed, "access_token": "access"})
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("{}"))
		}
	}))
	defer idp.Close()

	setIssuer(idp.URL + "/realms/orca/")
	currentIssuer, _, _ := snapshot()
	upstream := &UpstreamConfig{
		Issuer:         currentIssuer,
		ClientID:       "desktop-provider",
		AllowedEmails:  []string{"alice@example.com"},
		AllowedDomains: []string{"allowed.test", "kelvin.test"},
	}
	service := newTestService(t, Config{
		Issuer:   "https://auth.example",
		ClientID: "desktop",
		Secret:   "",
		Email:    "",
		UserID:   "admin",
		DataDir:  t.TempDir(),
		Upstream: upstream,
	})

	verifier := strings.Repeat("a", 43)
	redirectURI := "http://127.0.0.1:1234/auth/callback"
	query := url.Values{
		"client_id":             {"desktop"},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI},
		"nonce":                 {"desktop-nonce"},
		"state":                 {"desktop-state"},
		"code_challenge":        {hash(verifier)},
		"code_challenge_method": {"S256"},
		"local_profile_id":      {"local"},
	}
	post := func(path string, data any, access string) *httptest.ResponseRecorder {
		return jsonRequest(t, service, "/v1/desktop/auth/"+path, data, access)
	}
	start := func() string {
		recorder := serve(service, httptest.NewRequest(http.MethodGet, "https://auth.example/v1/desktop/auth/authorize?"+query.Encode(), nil))
		if recorder.Code != http.StatusSeeOther {
			t.Fatalf("authorize status = %d, body %s", recorder.Code, recorder.Body.String())
		}
		location, err := url.Parse(recorder.Header().Get("Location"))
		if err != nil {
			t.Fatalf("authorize location: %v", err)
		}
		setNonce(location.Query().Get("nonce"))
		return location.Query().Get("state")
	}
	addressNumber := 0
	callback := func(state string) *httptest.ResponseRecorder {
		addressNumber++
		request := httptest.NewRequest(http.MethodGet, "https://auth.example/v1/desktop/auth/upstream/callback?"+url.Values{
			"state": {state},
			"code":  {"provider-code"},
		}.Encode(), nil)
		setRemote(request, fmt.Sprintf("192.0.2.%d", addressNumber))
		return serve(service, request)
	}

	state := start()
	login := callback(state)
	if login.Code != http.StatusSeeOther {
		t.Fatalf("callback status = %d, body %s", login.Code, login.Body.String())
	}
	loginLocation, err := url.Parse(login.Header().Get("Location"))
	if err != nil {
		t.Fatalf("login location: %v", err)
	}
	code := loginLocation.Query().Get("code")
	if code == "" || loginLocation.Query().Has("error") {
		t.Fatalf("login location %s", loginLocation)
	}
	if status := callback(state).Code; status != http.StatusUnauthorized {
		t.Fatalf("replayed state = %d", status)
	}
	exchange := post("session", map[string]any{
		"code":           code,
		"codeVerifier":   verifier,
		"nonce":          "desktop-nonce",
		"state":          "desktop-state",
		"redirectUri":    redirectURI,
		"localProfileId": "local",
	}, "")
	if exchange.Code != http.StatusOK {
		t.Fatalf("session = %d, body %s", exchange.Code, exchange.Body.String())
	}
	session := decodeJSON(t, exchange)
	sessionCloud := session["cloud"].(map[string]any)
	expectedUser := hash(currentIssuer) + ":alice"
	if jsonString(t, sessionCloud, "userId") != expectedUser || jsonString(t, sessionCloud, "email") != "alice@example.com" {
		t.Fatalf("cloud %#v", sessionCloud)
	}
	profileID := jsonString(t, sessionCloud, "cloudProfileId")
	accessToken := jsonString(t, session, "accessToken")
	refreshToken := jsonString(t, session, "refreshToken")

	hostKey := make([]byte, 32)
	hostID := hash(string(hostKey))[:16]
	minted := post("relay-token", map[string]any{
		"relayHostId":      hostID,
		"hostPublicKeyB64": base64.StdEncoding.EncodeToString(hostKey),
	}, accessToken)
	mintedBody := decodeJSON(t, minted)
	jwksRecorder := serve(service, httptest.NewRequest(http.MethodGet, "https://auth.example/.well-known/jwks.json", nil))
	keys, err := parseJWKS(jwksRecorder.Body.Bytes())
	if err != nil {
		t.Fatalf("parse jwks: %v", err)
	}
	verified, err := jwt.Parse(jsonString(t, mintedBody, "relayToken"), func(token *jwt.Token) (any, error) {
		return findJWKKey(token, keys)
	})
	if err != nil {
		t.Fatalf("verify relay token: %v", err)
	}
	relayClaims := verified.Claims.(jwt.MapClaims)
	if relayClaims["sub"] != expectedUser || relayClaims["prof"] != profileID {
		t.Fatalf("relay claims %#v", relayClaims)
	}

	refreshed := decodeJSON(t, post("refresh", map[string]any{"refreshToken": refreshToken}, ""))
	refreshedCloud := refreshed["cloud"].(map[string]any)
	if jsonString(t, refreshedCloud, "userId") != expectedUser {
		t.Fatalf("refreshed cloud %#v", refreshedCloud)
	}
	if _, err := service.db.Exec("UPDATE sessions SET expires=4102444800000"); err != nil {
		t.Fatalf("update expiry: %v", err)
	}
	profile := decodeJSON(t, post("profile", map[string]any{"refreshToken": jsonString(t, refreshed, "refreshToken")}, jsonString(t, refreshed, "accessToken")))
	profileCloud := profile["cloud"].(map[string]any)
	if jsonString(t, profileCloud, "userId") != expectedUser ||
		jsonString(t, profileCloud, "email") != "alice@example.com" ||
		jsonString(t, profileCloud, "displayName") != "Alice" {
		t.Fatalf("profile cloud %#v", profileCloud)
	}
	rows, err := service.db.Query("SELECT expires FROM sessions ORDER BY rowid")
	if err != nil {
		t.Fatalf("query expiry: %v", err)
	}
	var expiries []int64
	for rows.Next() {
		var expires int64
		if err := rows.Scan(&expires); err != nil {
			t.Fatalf("scan expiry: %v", err)
		}
		expiries = append(expiries, expires)
	}
	rows.Close()
	if len(expiries) != 2 || expiries[1] != 4102444800000 {
		t.Fatalf("expiries %#v", expiries)
	}

	upstream.AllowedEmails = nil
	upstream.AllowedDomains = []string{"other.test"}
	profileRefresh := jsonString(t, profile, "refreshToken")
	profileAccess := jsonString(t, profile, "accessToken")
	if status := post("refresh", map[string]any{"refreshToken": profileRefresh}, "").Code; status != http.StatusUnauthorized {
		t.Fatalf("allowlist refresh = %d", status)
	}
	if status := post("profile", map[string]any{"refreshToken": profileRefresh}, profileAccess).Code; status != http.StatusUnauthorized {
		t.Fatalf("allowlist profile = %d", status)
	}
	if status := post("relay-token", map[string]any{"relayHostId": hostID, "hostPublicKeyB64": base64.StdEncoding.EncodeToString(hostKey)}, profileAccess).Code; status != http.StatusUnauthorized {
		t.Fatalf("allowlist relay token = %d", status)
	}
	if status := post("capabilities", map[string]any{}, profileAccess).Code; status != http.StatusUnauthorized {
		t.Fatalf("allowlist capabilities = %d", status)
	}
	if status := post("logout", map[string]any{"refreshToken": profileRefresh}, profileAccess).Code; status != http.StatusOK {
		t.Fatalf("logout = %d", status)
	}
	upstream.AllowedEmails = []string{"alice@example.com"}
	upstream.AllowedDomains = []string{"allowed.test", "kelvin.test"}

	for _, rejectedVariant := range []string{"nonce", "audience", "issuer", "expired", "unverified", "missing_verified", "string_verified", "email", "domain", "unicode", "none", "multi_missing_azp", "multi_wrong_azp", "userinfo_missing_verified"} {
		setVariant(rejectedVariant)
		rejected := callback(start())
		if rejected.Code != http.StatusSeeOther {
			t.Fatalf("%s callback status = %d", rejectedVariant, rejected.Code)
		}
		location, err := url.Parse(rejected.Header().Get("Location"))
		if err != nil {
			t.Fatalf("%s location: %v", rejectedVariant, err)
		}
		if location.Scheme+"://"+location.Host != "http://127.0.0.1:1234" {
			t.Fatalf("%s origin = %s", rejectedVariant, location)
		}
		if location.Query().Get("error") != "invalid_grant" || location.Query().Get("state") != "desktop-state" {
			t.Fatalf("%s location = %s", rejectedVariant, location)
		}
	}
	for _, acceptedVariant := range []string{"userinfo_verified", "multi_correct_azp", "optional_userinfo_failure"} {
		setVariant(acceptedVariant)
		response := callback(start())
		if response.Code != http.StatusSeeOther {
			t.Fatalf("%s callback status = %d", acceptedVariant, response.Code)
		}
		location, err := url.Parse(response.Header().Get("Location"))
		if err != nil {
			t.Fatalf("%s location: %v", acceptedVariant, err)
		}
		if location.Query().Get("code") == "" || location.Query().Has("error") {
			t.Fatalf("%s location = %s", acceptedVariant, location)
		}
	}
	setVariant("userinfo_failure")
	unavailable, err := url.Parse(callback(start()).Header().Get("Location"))
	if err != nil {
		t.Fatalf("unavailable location: %v", err)
	}
	if unavailable.Query().Get("error") != "invalid_grant" {
		t.Fatalf("unavailable location = %s", unavailable)
	}
	if status := callback("tampered").Code; status != http.StatusUnauthorized {
		t.Fatalf("tampered state = %d", status)
	}
}

func TestRequiresExplicitUnrestrictedPolicyAndRefusesLegacySessionsInUpstreamOnlyMode(t *testing.T) {
	dir := t.TempDir()
	base := Config{
		Issuer:   "https://auth.example",
		ClientID: "desktop",
		Secret:   strings.Repeat("a", 32),
		Email:    "admin@example.com",
		UserID:   "admin",
		DataDir:  dir,
	}
	upstream := &UpstreamConfig{Issuer: "https://id.example", ClientID: "provider"}
	missingPolicy := base
	missingPolicy.Upstream = upstream
	if _, err := CreateService(missingPolicy); err == nil || err.Error() != "Upstream requires an allowlist or explicit allowAny" {
		t.Fatalf("unrestricted policy error = %v", err)
	}

	admin := newTestService(t, base)
	verifier := strings.Repeat("a", 43)
	redirectURI := "http://127.0.0.1:1234/auth/callback"
	query := url.Values{
		"client_id":             {"desktop"},
		"response_type":         {"code"},
		"redirect_uri":          {redirectURI},
		"nonce":                 {"nonce"},
		"state":                 {"state"},
		"code_challenge":        {hash(verifier)},
		"code_challenge_method": {"S256"},
		"local_profile_id":      {"local"},
	}
	login := formRequest(t, admin, "/v1/desktop/auth/authorize?"+query.Encode(), url.Values{"secret": {base.Secret}})
	location, err := url.Parse(login.Header().Get("Location"))
	if err != nil {
		t.Fatalf("login location: %v", err)
	}
	session := decodeJSON(t, jsonRequest(t, admin, "/v1/desktop/auth/session", map[string]any{
		"code":           location.Query().Get("code"),
		"codeVerifier":   verifier,
		"nonce":          "nonce",
		"state":          "state",
		"redirectUri":    redirectURI,
		"localProfileId": "local",
	}, ""))
	refreshToken := jsonString(t, session, "refreshToken")
	admin.Close()

	database, err := sql.Open("sqlite", filepath.Join(dir, "sessions.sqlite"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	if _, err := database.Exec("UPDATE sessions SET user_id=NULL"); err != nil {
		database.Close()
		t.Fatalf("clear user id: %v", err)
	}
	database.Close()

	upstream.AllowAny = true
	legacyConfig := base
	legacyConfig.Upstream = upstream
	legacy := newTestService(t, legacyConfig)
	if status := jsonRequest(t, legacy, "/v1/desktop/auth/refresh", map[string]any{"refreshToken": refreshToken}, "").Code; status != http.StatusUnauthorized {
		t.Fatalf("legacy refresh = %d", status)
	}
}

func TestUsesDiscoveryAndExplicitClientAuthenticationWhileRetainingPublicClients(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	var receivedAuthorization string
	var receivedBody string
	var received bool
	issuer := ""

	setMethods := func(value []string) { mu.Lock(); methods = value; mu.Unlock() }
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		currentIssuer, currentMethods := issuer, methods
		mu.Unlock()
		w.Header().Set("content-type", "application/json")
		if r.URL.Path == "/.well-known/openid-configuration" {
			document := map[string]any{
				"issuer":                 currentIssuer,
				"authorization_endpoint": currentIssuer + "/authorize",
				"token_endpoint":         currentIssuer + "/token",
				"jwks_uri":               currentIssuer + "/keys",
			}
			if currentMethods != nil {
				document["token_endpoint_auth_methods_supported"] = currentMethods
			}
			json.NewEncoder(w).Encode(document)
			return
		}
		var builder strings.Builder
		buffer := make([]byte, 4096)
		for {
			n, readErr := r.Body.Read(buffer)
			if n > 0 {
				builder.Write(buffer[:n])
			}
			if readErr != nil {
				break
			}
		}
		mu.Lock()
		received = true
		receivedAuthorization = r.Header.Get("Authorization")
		receivedBody = builder.String()
		mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("{}"))
	}))
	defer idp.Close()
	mu.Lock()
	issuer = idp.URL
	mu.Unlock()

	exchange := func(clientSecret, method string) (string, string, error) {
		mu.Lock()
		received = false
		receivedAuthorization = ""
		receivedBody = ""
		mu.Unlock()
		client := UpstreamOIDC(&UpstreamConfig{
			Issuer:                  idp.URL,
			ClientID:                "client:id",
			ClientSecret:            clientSecret,
			TokenEndpointAuthMethod: method,
		}, "https://auth.example/callback")
		_, exchangeErr := client.Exchange("code", "verifier", "nonce")
		mu.Lock()
		defer mu.Unlock()
		if !received {
			t.Fatalf("token endpoint was not called")
		}
		return receivedAuthorization, receivedBody, exchangeErr
	}

	expectedBasic := func(secret string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(formEncodeValue("client:id")+":"+formEncodeValue(secret)))
	}
	if encoded := formEncodeValue("s e:c"); encoded != "s+e%3Ac" {
		t.Fatalf("form encoding = %q", encoded)
	}
	if encoded := formEncodeValue("client:id"); encoded != "client%3Aid" {
		t.Fatalf("form encoding = %q", encoded)
	}

	authorization, body, err := exchange("s e:c", "")
	if err == nil {
		t.Fatal("expected exchange error")
	}
	if authorization != expectedBasic("s e:c") {
		t.Fatalf("authorization = %q", authorization)
	}
	if body != "grant_type=authorization_code&code=code&redirect_uri=https%3A%2F%2Fauth.example%2Fcallback&code_verifier=verifier" {
		t.Fatalf("body = %q", body)
	}

	setMethods([]string{"client_secret_post"})
	authorization, body, _ = exchange("secret", "")
	if authorization != "" {
		t.Fatalf("post authorization = %q", authorization)
	}
	if parsed, _ := url.ParseQuery(body); parsed.Get("client_secret") != "secret" {
		t.Fatalf("post body = %q", body)
	}
	authorization, _, _ = exchange("secret", "client_secret_basic")
	if authorization != expectedBasic("secret") {
		t.Fatalf("basic authorization = %q", authorization)
	}

	setMethods([]string{"client_secret_basic", "client_secret_post"})
	if authorization, _, _ = exchange("secret", ""); authorization != expectedBasic("secret") {
		t.Fatalf("default authorization = %q", authorization)
	}
	_, body, _ = exchange("secret", "client_secret_post")
	if parsed, _ := url.ParseQuery(body); parsed.Get("client_secret") != "secret" {
		t.Fatalf("explicit post body = %q", body)
	}

	setMethods(nil)
	authorization, body, _ = exchange("", "")
	if authorization != "" {
		t.Fatalf("public authorization = %q", authorization)
	}
	parsed, _ := url.ParseQuery(body)
	if parsed.Has("client_secret") {
		t.Fatalf("public body leaked secret: %q", body)
	}
	if parsed.Get("client_id") != "client:id" {
		t.Fatalf("public client id = %q", parsed.Get("client_id"))
	}
}
