package main

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"errors"
	"math/big"
	"net/http"
	"regexp"
	"strings"
)

// Client contract source: Orca 1.4.274 orcad-retained-source. JSON field names
// below are verbatim; do not rename.

const (
	signInExpiresInSeconds = 600
	signInIntervalSeconds  = 5
)

const userCodeAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

var signInCodeChallengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

type signInStartInput struct {
	ClientID            string
	Scope               string
	CodeChallenge       string
	CodeChallengeMethod string
	State               string
	Nonce               string
	LocalProfileID      string
	MachineLabel        string
	MachinePlatform     string
}

type signInRow struct {
	ClaimHash       string
	Challenge       string
	Nonce           string
	State           string
	Profile         string
	UserCode        string
	MachineLabel    string
	MachinePlatform string
	Expires         int64
	Status          string
}

func (s *Service) initServerSignIn() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS server_sign_in_requests (id_hash TEXT PRIMARY KEY, claim_hash TEXT NOT NULL, challenge TEXT NOT NULL, nonce TEXT NOT NULL, state TEXT NOT NULL, profile TEXT NOT NULL, user_code TEXT NOT NULL, machine_label TEXT NOT NULL, machine_platform TEXT NOT NULL, expires INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending')`)
	return err
}

func (s *Service) signInRedirectURI() string {
	return s.cfg.Issuer + "/v1/desktop/auth/server-sign-in/code"
}

func (s *Service) signInReject(w http.ResponseWriter, errorCode string, status int) {
	writeJSON(w, status, map[string]string{"error": errorCode})
}

func (s *Service) signInPage(w http.ResponseWriter, status int, html string) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	writeHTML(w, status, html)
}

func signInMessage(text string) string {
	return `<!doctype html><title>Orca sign in</title><h1>Orca sign in</h1><p>` + text + `</p>`
}

func escapeHTML(value string) string {
	replacer := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&#39;",
	)
	return replacer.Replace(value)
}

func randomUserCode() (string, error) {
	var builder strings.Builder
	for index := range 9 {
		if index == 4 {
			builder.WriteByte('-')
			continue
		}
		n, err := rand.Int(rand.Reader, big.NewInt(36))
		if err != nil {
			return "", err
		}
		builder.WriteByte(userCodeAlphabet[n.Int64()])
	}
	return builder.String(), nil
}

func (s *Service) signInRow(requestID string) (*signInRow, error) {
	row := s.db.QueryRow(
		"SELECT claim_hash,challenge,nonce,state,profile,user_code,machine_label,machine_platform,expires,status FROM server_sign_in_requests WHERE id_hash=?",
		hash(requestID),
	)
	var found signInRow
	err := row.Scan(&found.ClaimHash, &found.Challenge, &found.Nonce, &found.State, &found.Profile, &found.UserCode, &found.MachineLabel, &found.MachinePlatform, &found.Expires, &found.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &found, nil
}

func matchesClaim(claimToken, claimHash string) bool {
	return subtle.ConstantTimeCompare([]byte(hash(claimToken)), []byte(claimHash)) == 1
}

func (s *Service) identifiedSignIn(requestID, claimToken string) (*signInRow, error) {
	found, err := s.signInRow(requestID)
	if err != nil || found == nil {
		return nil, err
	}
	if !matchesClaim(claimToken, found.ClaimHash) {
		return nil, nil
	}
	return found, nil
}

func (s *Service) knownClient(clientID string) bool {
	return clientID == "orca-server" || clientID == s.cfg.ClientID
}

func (s *Service) adminSecretMode() bool {
	return s.cfg.Upstream == nil && s.cfg.Secret != ""
}

func (s *Service) handleClientProbe(w http.ResponseWriter, clientID string) {
	if s.knownClient(clientID) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	s.signInReject(w, "unknown_client", http.StatusNotFound)
}

func (s *Service) handleSignInStart(w http.ResponseWriter, r *http.Request) {
	if !s.adminSecretMode() {
		s.signInReject(w, "server_sign_in_requires_admin_secret", http.StatusNotImplemented)
		return
	}
	limiter := s.rate(r, "server_sign_in_requests", -1, 30)
	if limiter.limited {
		s.signInReject(w, "rate_limited", http.StatusTooManyRequests)
		return
	}
	limiter.failure()
	data, ok := s.readBodyOrFail(w, r)
	if !ok {
		return
	}
	object, objectOK := decodeObject(data)
	input := signInStartInput{}
	inputOK := objectOK
	if inputOK {
		var valid bool
		input.ClientID, valid = fieldString(object, "clientId")
		inputOK = inputOK && valid
	}
	if inputOK {
		var valid bool
		input.Scope, valid = fieldString(object, "scope")
		inputOK = inputOK && valid
	}
	if inputOK {
		var valid bool
		input.CodeChallenge, valid = fieldString(object, "codeChallenge")
		inputOK = inputOK && valid && signInCodeChallengeRe.MatchString(input.CodeChallenge)
	}
	if inputOK {
		var valid bool
		input.CodeChallengeMethod, valid = fieldString(object, "codeChallengeMethod")
		inputOK = inputOK && valid && input.CodeChallengeMethod == "S256"
	}
	if inputOK {
		var valid bool
		input.State, valid = fieldString(object, "state")
		inputOK = inputOK && valid
	}
	if inputOK {
		var valid bool
		input.Nonce, valid = fieldString(object, "nonce")
		inputOK = inputOK && valid
	}
	if inputOK {
		var valid bool
		input.LocalProfileID, valid = fieldString(object, "localProfileId")
		inputOK = inputOK && valid
	}
	if inputOK {
		var valid bool
		input.MachineLabel, valid = fieldString(object, "machineLabel")
		if !valid {
			inputOK = false
		} else {
			n := jsLen(input.MachineLabel)
			inputOK = n >= 1 && n <= 256
		}
	}
	if inputOK {
		var valid bool
		input.MachinePlatform, valid = fieldString(object, "machinePlatform")
		inputOK = inputOK && valid
	}
	if !inputOK || !s.knownClient(input.ClientID) {
		s.signInReject(w, "invalid_request", http.StatusBadRequest)
		return
	}
	requestID, err := token()
	if err != nil {
		internalError(w)
		return
	}
	claimToken, err := token()
	if err != nil {
		internalError(w)
		return
	}
	code, err := randomUserCode()
	if err != nil {
		internalError(w)
		return
	}
	if _, err := s.db.Exec(
		"INSERT INTO server_sign_in_requests (id_hash,claim_hash,challenge,nonce,state,profile,user_code,machine_label,machine_platform,expires) VALUES (?,?,?,?,?,?,?,?,?,?)",
		hash(requestID), hash(claimToken), input.CodeChallenge, input.Nonce, input.State, input.LocalProfileID, code, input.MachineLabel, input.MachinePlatform, s.nowMillis()+signInExpiresInSeconds*1000,
	); err != nil {
		internalError(w)
		return
	}
	s.audit("server_sign_in_requested")
	writeJSON(w, http.StatusOK, map[string]any{
		"requestId":        requestID,
		"claimToken":       claimToken,
		"userCode":         code,
		"verificationUrl":  s.cfg.Issuer + "/v1/server-sign-in/approve?request=" + requestID,
		"intervalSeconds":  signInIntervalSeconds,
		"expiresInSeconds": signInExpiresInSeconds,
	})
}

func (s *Service) handleSignInPoll(w http.ResponseWriter, r *http.Request) {
	data, ok := s.readBodyOrFail(w, r)
	if !ok {
		return
	}
	object, objectOK := decodeObject(data)
	requestID, requestOK := "", false
	claimToken, claimOK := "", false
	if objectOK {
		requestID, requestOK = fieldString(object, "requestId")
		claimToken, claimOK = fieldString(object, "claimToken")
	}
	if !objectOK || !requestOK || !claimOK {
		s.signInReject(w, "invalid_request", http.StatusBadRequest)
		return
	}
	found, err := s.identifiedSignIn(requestID, claimToken)
	if err != nil {
		internalError(w)
		return
	}
	if found == nil {
		s.signInReject(w, "unknown_request", http.StatusNotFound)
		return
	}
	if found.Expires < s.nowMillis() {
		writeJSON(w, http.StatusOK, map[string]string{"status": "expired"})
		return
	}
	if found.Status == "pending" || found.Status == "denied" {
		writeJSON(w, http.StatusOK, map[string]string{"status": found.Status})
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		internalError(w)
		return
	}
	var status string
	var expires int64
	if err := tx.QueryRow("SELECT status, expires FROM server_sign_in_requests WHERE id_hash=?", hash(requestID)).Scan(&status, &expires); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			tx.Commit()
			s.signInReject(w, "unknown_request", http.StatusNotFound)
			return
		}
		tx.Rollback()
		internalError(w)
		return
	}
	if expires < s.nowMillis() {
		tx.Commit()
		writeJSON(w, http.StatusOK, map[string]string{"status": "expired"})
		return
	}
	if status == "pending" || status == "denied" {
		tx.Commit()
		writeJSON(w, http.StatusOK, map[string]string{"status": status})
		return
	}
	code, err := token()
	if err != nil {
		tx.Rollback()
		internalError(w)
		return
	}
	if _, err := tx.Exec(
		"INSERT INTO codes (hash,challenge,nonce,state,redirect,profile,expires,user_id,email,name,email_verified) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
		hash(code), found.Challenge, found.Nonce, found.State, s.signInRedirectURI(), found.Profile, s.nowMillis()+codeTTL, s.cfg.UserID, s.cfg.Email, "", 0,
	); err != nil {
		tx.Rollback()
		internalError(w)
		return
	}
	if _, err := tx.Exec("DELETE FROM server_sign_in_requests WHERE id_hash=?", hash(requestID)); err != nil {
		tx.Rollback()
		internalError(w)
		return
	}
	if err := tx.Commit(); err != nil {
		internalError(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "approved",
		"code":        code,
		"redirectUri": s.signInRedirectURI(),
	})
}

func (s *Service) handleSignInClose(w http.ResponseWriter, r *http.Request) {
	data, ok := s.readBodyOrFail(w, r)
	if !ok {
		return
	}
	object, objectOK := decodeObject(data)
	requestID, requestOK := "", false
	claimToken, claimOK := "", false
	if objectOK {
		requestID, requestOK = fieldString(object, "requestId")
		claimToken, claimOK = fieldString(object, "claimToken")
	}
	if !objectOK || !requestOK || !claimOK {
		s.signInReject(w, "invalid_request", http.StatusBadRequest)
		return
	}
	found, err := s.identifiedSignIn(requestID, claimToken)
	if err != nil {
		internalError(w)
		return
	}
	if found == nil {
		s.signInReject(w, "unknown_request", http.StatusNotFound)
		return
	}
	if _, err := s.db.Exec("DELETE FROM server_sign_in_requests WHERE id_hash=?", hash(requestID)); err != nil {
		internalError(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleSignInApprovePage(w http.ResponseWriter, r *http.Request) {
	if !s.adminSecretMode() {
		s.signInPage(w, http.StatusNotImplemented, signInMessage("Server sign-in requires admin-secret mode."))
		return
	}
	requestID := r.URL.Query().Get("request")
	found, err := s.signInRow(requestID)
	if err != nil {
		internalError(w)
		return
	}
	if found == nil {
		s.signInPage(w, http.StatusNotFound, signInMessage("This sign-in request is unknown. Open the link shown by Orca on your server again."))
		return
	}
	if found.Expires < s.nowMillis() {
		s.signInPage(w, http.StatusGone, signInMessage("This sign-in request has expired. Start again on your server."))
		return
	}
	if found.Status != "pending" {
		s.signInPage(w, http.StatusOK, signInMessage("Sign-in code "+escapeHTML(found.UserCode)+" was already "+found.Status+"."))
		return
	}
	html := `<!doctype html><title>Orca sign in</title><h1>Approve server sign-in</h1><p>Approve sign-in code <strong>` + escapeHTML(found.UserCode) + `</strong> from <strong>` + escapeHTML(found.MachineLabel) + `</strong> (` + escapeHTML(found.MachinePlatform) + `).</p><form method="post"><input type="hidden" name="request" value="` + escapeHTML(requestID) + `"><label>Admin secret <input type="password" name="secret" required autofocus></label> <button name="action" value="approve">Approve</button> <button name="action" value="deny">Deny</button></form>`
	s.signInPage(w, http.StatusOK, html)
}

func (s *Service) handleSignInApprove(w http.ResponseWriter, r *http.Request) {
	limiter := s.rate(r, "login", 100, 10)
	if limiter.limited {
		s.signInReject(w, "rate_limited", http.StatusTooManyRequests)
		return
	}
	form, ok := s.readFormOrFail(w, r)
	if !ok {
		return
	}
	requestID, requestOK := form["request"]
	secret, secretOK := form["secret"]
	action, actionOK := form["action"]
	if !requestOK || !secretOK || !actionOK || (action != "approve" && action != "deny") {
		s.signInReject(w, "invalid_request", http.StatusBadRequest)
		return
	}
	found, err := s.signInRow(requestID)
	if err != nil {
		internalError(w)
		return
	}
	if found == nil {
		s.signInPage(w, http.StatusNotFound, signInMessage("This sign-in request is unknown. Open the link shown by Orca on your server again."))
		return
	}
	if found.Expires < s.nowMillis() {
		s.signInPage(w, http.StatusGone, signInMessage("This sign-in request has expired. Start again on your server."))
		return
	}
	if found.Status != "pending" {
		s.signInPage(w, http.StatusOK, signInMessage("Sign-in code "+escapeHTML(found.UserCode)+" was already "+found.Status+"."))
		return
	}
	if !equal(secret, s.cfg.Secret) {
		limiter.failure()
		s.audit("secret_invalid")
		s.signInReject(w, "invalid_credentials", http.StatusUnauthorized)
		return
	}
	approved := action == "approve"
	status := "denied"
	if approved {
		status = "approved"
	}
	if _, err := s.db.Exec("UPDATE server_sign_in_requests SET status=? WHERE id_hash=?", status, hash(requestID)); err != nil {
		internalError(w)
		return
	}
	if approved {
		s.audit("server_sign_in_approved")
	} else {
		s.audit("server_sign_in_denied")
	}
	verb := "denied"
	if approved {
		verb = "approved"
	}
	s.signInPage(w, http.StatusOK, signInMessage("Sign-in code "+escapeHTML(found.UserCode)+" "+verb+". You can close this page."))
}

func (s *Service) handleSignInCodePage(w http.ResponseWriter) {
	s.signInPage(w, http.StatusOK, signInMessage("This address is only used internally during Orca sign-in. There is nothing to show here."))
}
