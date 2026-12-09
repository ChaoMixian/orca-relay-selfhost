package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/golang-jwt/jwt/v5"
	_ "modernc.org/sqlite"
)

const (
	accessTTL  int64 = 15 * 60_000
	refreshTTL int64 = 30 * 86400_000
	maxBody          = 8192
	codeTTL    int64 = 300_000
)

// Config is the relay-auth service configuration (mirrors the TypeScript Config).
type Config struct {
	Issuer            string
	ClientID          string
	Secret            string
	Email             string
	UserID            string
	Upstream          *UpstreamConfig
	DataDir           string
	SigningKey        string
	PreviousPublicKey string
	TrustProxy        bool
}

// UpstreamConfig mirrors the TypeScript upstream OIDC configuration. It is held
// by pointer so callers that mutate allowlists see the change immediately, like
// the mutable object used by the TypeScript tests.
type UpstreamConfig struct {
	Issuer                  string
	ClientID                string
	ClientSecret            string
	TokenEndpointAuthMethod string
	AllowedEmails           []string
	AllowedDomains          []string
	KeepSecretLogin         bool
	AllowAny                bool
	AllowCrossOrigin        bool
}

// Identity is the result of a successful upstream or secret login.
type Identity struct {
	UserID string
	Email  string
	Name   string
}

// Session mirrors a row from the sessions table as seen through access tokens.
type Session struct {
	ID            string
	Profile       string
	Expires       int64
	Revoked       int
	UserID        sql.NullString
	Email         sql.NullString
	Name          sql.NullString
	EmailVerified sql.NullString
}

type Cloud struct {
	CloudProfileID string `json:"cloudProfileId"`
	UserID         string `json:"userId"`
	Email          string `json:"email"`
	DisplayName    string `json:"displayName,omitempty"`
	LinkedAt       int64  `json:"linkedAt"`
}

type Capabilities struct {
	Flags       map[string]bool `json:"flags"`
	RefreshedAt int64           `json:"refreshedAt"`
}

type Info struct {
	Cloud         Cloud        `json:"cloud"`
	Organizations []any        `json:"organizations"`
	Capabilities  Capabilities `json:"capabilities"`
}

type SessionResponse struct {
	AccessToken   string       `json:"accessToken"`
	RefreshToken  string       `json:"refreshToken"`
	ExpiresAt     int64        `json:"expiresAt"`
	Cloud         Cloud        `json:"cloud"`
	Organizations []any        `json:"organizations"`
	Capabilities  Capabilities `json:"capabilities"`
}

type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
}

// Service is a running relay-auth instance.
type Service struct {
	cfg        Config
	db         *sql.DB
	privateKey *ecdsa.PrivateKey
	kid        string
	jwksKeys   []JWK
	aesKey     []byte
	oidc       *UpstreamClient

	attempts   map[string][]int64
	attemptsMu sync.Mutex

	nowFn func() time.Time

	stop      chan struct{}
	stopOnce  sync.Once
	closeOnce sync.Once
	closeErr  error
	wg        sync.WaitGroup

	// beforeRelayTokenRecheck is a test seam used to interleave a logout between
	// signing and the final session recheck, mirroring the TS test that pauses
	// SignJWT.sign.
	beforeRelayTokenRecheck func()
}

type dbtx interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

func token() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(hash(a)), []byte(hash(b))) == 1
}

func newUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func jsLen(value string) int {
	return len(utf16.Encode([]rune(value)))
}

// CreateService builds the service, initializes signing keys and SQLite state.
func CreateService(cfg Config) (*Service, error) {
	if cfg.Upstream != nil && !cfg.Upstream.AllowAny &&
		len(cfg.Upstream.AllowedEmails) == 0 && len(cfg.Upstream.AllowedDomains) == 0 {
		return nil, errors.New("Upstream requires an allowlist or explicit allowAny")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	privateKey, pemText, err := loadSigningKey(cfg)
	if err != nil {
		return nil, err
	}
	public := publicJWK(&privateKey.PublicKey)
	public.Kid = jwkThumbprint(public)
	public.Alg = "ES256"
	public.Use = "sig"
	keys := []JWK{public}
	if cfg.PreviousPublicKey != "" {
		prev, err := loadPublicKey(cfg.PreviousPublicKey)
		if err != nil {
			return nil, err
		}
		key := publicJWK(prev)
		key.Kid = jwkThumbprint(key)
		key.Alg = "ES256"
		key.Use = "sig"
		keys = append(keys, key)
	}

	db, err := openDatabase(filepath.Join(cfg.DataDir, "sessions.sqlite"))
	if err != nil {
		return nil, err
	}

	keyMaterial := cfg.Secret
	if keyMaterial == "" {
		keyMaterial = pemText
	}
	sum := sha256.Sum256(append([]byte("orca-refresh-replay:"), []byte(keyMaterial)...))

	s := &Service{
		cfg:        cfg,
		db:         db,
		privateKey: privateKey,
		kid:        public.Kid,
		jwksKeys:   keys,
		aesKey:     sum[:],
		attempts:   map[string][]int64{},
		nowFn:      time.Now,
		stop:       make(chan struct{}),
	}
	if cfg.Upstream != nil {
		s.oidc = UpstreamOIDC(cfg.Upstream, cfg.Issuer+"/v1/desktop/auth/upstream/callback")
	}
	if err := s.initServerSignIn(); err != nil {
		db.Close()
		return nil, err
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.purge()
			case <-s.stop:
				return
			}
		}
	}()
	return s, nil
}

// Close stops the cleanup loop and closes the database.
func (s *Service) Close() error {
	s.stopOnce.Do(func() { close(s.stop) })
	s.wg.Wait()
	s.closeOnce.Do(func() { s.closeErr = s.db.Close() })
	return s.closeErr
}

// Handler returns the HTTP handler for the service.
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Service) nowMillis() int64 {
	return s.nowFn().UnixMilli()
}

func (s *Service) audit(reason string) {
	fmt.Fprintf(os.Stdout, "relay-auth: %s\n", reason)
}

func (s *Service) logReject(reason string) {
	fmt.Fprintf(os.Stdout, "relay-auth: reject_%s\n", reason)
}

// ---------------------------------------------------------------------------
// Signing keys

func loadSigningKey(cfg Config) (*ecdsa.PrivateKey, string, error) {
	pemText := cfg.SigningKey
	keyPath := filepath.Join(cfg.DataDir, "signing-key.pem")
	if pemText == "" {
		if _, err := os.Stat(keyPath); err != nil {
			if !os.IsNotExist(err) {
				return nil, "", err
			}
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return nil, "", err
			}
			der, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				return nil, "", err
			}
			data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
			temporary := filepath.Join(cfg.DataDir, fmt.Sprintf(".signing-key-%s.tmp", newUUID()))
			f, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return nil, "", err
			}
			_, werr := f.Write(data)
			cerr := f.Close()
			if werr != nil || cerr != nil {
				os.Remove(temporary)
				if werr != nil {
					return nil, "", werr
				}
				return nil, "", cerr
			}
			if err := os.Rename(temporary, keyPath); err != nil {
				os.Remove(temporary)
				return nil, "", err
			}
		}
		data, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, "", err
		}
		pemText = string(data)
	}
	key, err := parsePrivateKey(pemText)
	if err != nil {
		return nil, "", err
	}
	return key, pemText, nil
}

func parsePrivateKey(pemText string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("failed to parse private key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("unsupported private key")
	}
	return key, nil
}

func loadPublicKey(pemText string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("failed to parse public key PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("unsupported public key")
	}
	return key, nil
}

func publicJWK(key *ecdsa.PublicKey) JWK {
	return JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32))),
		Y:   base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32))),
	}
}

func jwkThumbprint(key JWK) string {
	canonical := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, key.Crv, key.Kty, key.X, key.Y)
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// SQLite

func openDatabase(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	statements := []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA foreign_keys=ON",
		`CREATE TABLE IF NOT EXISTS codes (hash TEXT PRIMARY KEY, challenge TEXT NOT NULL, nonce TEXT NOT NULL, state TEXT NOT NULL, redirect TEXT NOT NULL, profile TEXT NOT NULL, expires INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, profile TEXT NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS refresh (hash TEXT PRIMARY KEY, session TEXT NOT NULL REFERENCES sessions(id), used INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS access (hash TEXT PRIMARY KEY, session TEXT NOT NULL REFERENCES sessions(id), expires INTEGER NOT NULL)`,
	}
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			db.Close()
			return nil, err
		}
	}
	columns, err := tableColumns(db, "refresh")
	if err != nil {
		db.Close()
		return nil, err
	}
	if !columns["rotated_at"] {
		if _, err := db.Exec("ALTER TABLE refresh ADD COLUMN rotated_at INTEGER"); err != nil {
			db.Close()
			return nil, err
		}
	}
	if !columns["successor"] {
		if _, err := db.Exec("ALTER TABLE refresh ADD COLUMN successor TEXT"); err != nil {
			db.Close()
			return nil, err
		}
	}
	for _, table := range []string{"codes", "sessions"} {
		fields, err := tableColumns(db, table)
		if err != nil {
			db.Close()
			return nil, err
		}
		for _, field := range []string{"user_id", "email", "name", "email_verified"} {
			if !fields[field] {
				if _, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s TEXT", table, field)); err != nil {
					db.Close()
					return nil, err
				}
			}
		}
	}
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS upstream_states (hash TEXT PRIMARY KEY, params TEXT NOT NULL, verifier TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL)"); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func tableColumns(q dbtx, table string) (map[string]bool, error) {
	rows, err := q.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		columns[name] = true
	}
	return columns, rows.Err()
}

func (s *Service) purge() {
	now := s.nowMillis()
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{"DELETE FROM codes WHERE expires<?", []any{now}},
		{"DELETE FROM server_sign_in_requests WHERE expires<?", []any{now}},
		{"DELETE FROM upstream_states WHERE expires<?", []any{now}},
		{"DELETE FROM access WHERE expires<?", []any{now}},
		{"UPDATE refresh SET successor=NULL WHERE rotated_at<? AND successor IS NOT NULL", []any{now - 60_000}},
		{"DELETE FROM refresh WHERE session IN (SELECT id FROM sessions WHERE expires<? OR revoked=1)", []any{now}},
		{"DELETE FROM sessions WHERE (expires<? OR revoked=1) AND NOT EXISTS (SELECT 1 FROM access WHERE access.session=sessions.id)", []any{now}},
	} {
		s.db.Exec(statement.query, statement.args...)
	}
	s.attemptsMu.Lock()
	for ip, entries := range s.attempts {
		keep := false
		for _, t := range entries {
			if t > now-60_000 {
				keep = true
				break
			}
		}
		if !keep {
			delete(s.attempts, ip)
		}
	}
	s.attemptsMu.Unlock()
}

// ---------------------------------------------------------------------------
// Sessions and tokens

const sessionColumns = "s.id,s.profile,s.expires,s.revoked,s.user_id,s.email,s.name,s.email_verified"

func (s *Service) getSession(q dbtx, raw string) (*Session, error) {
	now := s.nowMillis()
	row := q.QueryRow(
		"SELECT "+sessionColumns+" FROM access a JOIN sessions s ON s.id=a.session WHERE a.hash=? AND a.expires>? AND s.expires>? AND s.revoked=0",
		hash(raw), now, now,
	)
	var sess Session
	err := row.Scan(&sess.ID, &sess.Profile, &sess.Expires, &sess.Revoked, &sess.UserID, &sess.Email, &sess.Name, &sess.EmailVerified)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &sess, nil
}

func (s *Service) cloud(sess *Session) Cloud {
	userID := s.cfg.UserID
	if sess.UserID.Valid {
		userID = sess.UserID.String
	}
	email := s.cfg.Email
	if sess.Email.Valid {
		email = sess.Email.String
	}
	c := Cloud{
		CloudProfileID: sess.Profile,
		UserID:         userID,
		Email:          email,
		LinkedAt:       s.nowMillis(),
	}
	if sess.Name.Valid && sess.Name.String != "" {
		c.DisplayName = sess.Name.String
	}
	return c
}

func (s *Service) info(sess *Session) Info {
	return Info{
		Cloud:         s.cloud(sess),
		Organizations: []any{},
		Capabilities: Capabilities{
			Flags:       map[string]bool{"relay.use": true},
			RefreshedAt: s.nowMillis(),
		},
	}
}

func (s *Service) issue(q dbtx, sess *Session) (SessionResponse, error) {
	access, err := token()
	if err != nil {
		return SessionResponse{}, err
	}
	refresh, err := token()
	if err != nil {
		return SessionResponse{}, err
	}
	expiresAt := s.nowMillis() + accessTTL
	if _, err := q.Exec("INSERT INTO access VALUES (?,?,?)", hash(access), sess.ID, expiresAt); err != nil {
		return SessionResponse{}, err
	}
	if _, err := q.Exec("INSERT INTO refresh (hash,session,used) VALUES (?,?,0)", hash(refresh), sess.ID); err != nil {
		return SessionResponse{}, err
	}
	info := s.info(sess)
	return SessionResponse{
		AccessToken:   access,
		RefreshToken:  refresh,
		ExpiresAt:     expiresAt,
		Cloud:         info.Cloud,
		Organizations: info.Organizations,
		Capabilities:  info.Capabilities,
	}, nil
}

func (s *Service) identityAllowed(sess *Session) bool {
	cfg := s.cfg.Upstream
	if cfg == nil {
		return true
	}
	prefix := hash(cfg.Issuer) + ":"
	if sess.UserID.Valid && strings.HasPrefix(sess.UserID.String, prefix) {
		verified := false
		if sess.EmailVerified.Valid {
			n, _ := strconv.Atoi(sess.EmailVerified.String)
			verified = n == 1
		}
		return verified && sess.Email.Valid && sess.Email.String != "" && AllowedEmail(*cfg, sess.Email.String)
	}
	return cfg.KeepSecretLogin && s.cfg.Secret != "" && (!sess.UserID.Valid || sess.UserID.String == "" || sess.UserID.String == s.cfg.UserID)
}

func insertSession(q dbtx, sess *Session) error {
	var verified any
	if sess.EmailVerified.Valid {
		if n, err := strconv.Atoi(sess.EmailVerified.String); err == nil {
			verified = n
		} else {
			verified = sess.EmailVerified.String
		}
	}
	_, err := q.Exec(
		"INSERT INTO sessions (id,profile,expires,revoked,user_id,email,name,email_verified) VALUES (?,?,?,0,?,?,?,?)",
		sess.ID, sess.Profile, sess.Expires, nullString(sess.UserID), nullString(sess.Email), nullString(sess.Name), verified,
	)
	return err
}

func nullString(v sql.NullString) any {
	if v.Valid {
		return v.String
	}
	return nil
}

type codeRow struct {
	Challenge     string
	Nonce         string
	State         string
	Redirect      string
	Profile       string
	Expires       int64
	UserID        sql.NullString
	Email         sql.NullString
	Name          sql.NullString
	EmailVerified sql.NullString
}

// takeCode atomically consumes an authorization code so a code can be
// redeemed at most once even under concurrent requests.
func (s *Service) takeCode(q dbtx, h string) (*codeRow, error) {
	row := q.QueryRow(
		"DELETE FROM codes WHERE hash=? RETURNING challenge,nonce,state,redirect,profile,expires,user_id,email,name,email_verified",
		h,
	)
	var c codeRow
	err := row.Scan(&c.Challenge, &c.Nonce, &c.State, &c.Redirect, &c.Profile, &c.Expires, &c.UserID, &c.Email, &c.Name, &c.EmailVerified)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ---------------------------------------------------------------------------
// HTTP plumbing

type cacheWriter struct {
	http.ResponseWriter
	path  string
	wrote bool
}

func (w *cacheWriter) WriteHeader(status int) {
	if !w.wrote {
		if w.path == "/.well-known/jwks.json" && status >= 200 && status < 300 {
			w.Header().Set("Cache-Control", "public, max-age=300")
		} else {
			w.Header().Set("Cache-Control", "no-store")
		}
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *cacheWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

var errBodyTooLarge = errors.New("request body too large")

func readLimited(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBody {
		return nil, errBodyTooLarge
	}
	return data, nil
}

func (s *Service) serveHTTP(w http.ResponseWriter, r *http.Request) {
	rw := &cacheWriter{ResponseWriter: w, path: r.URL.Path}
	if r.Body != nil && r.Body != http.NoBody {
		if r.ContentLength >= 0 && len(r.TransferEncoding) == 0 {
			if r.ContentLength > maxBody {
				writeJSON(rw, http.StatusRequestEntityTooLarge, map[string]string{"error": "request_too_large"})
				return
			}
		} else {
			data, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
			if err != nil {
				internalError(rw)
				return
			}
			if len(data) > maxBody {
				writeJSON(rw, http.StatusRequestEntityTooLarge, map[string]string{"error": "request_too_large"})
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(data))
			r.ContentLength = int64(len(data))
		}
	}
	s.route(rw, r)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		internalError(w)
		return
	}
	data := bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(data)
}

func writeHTML(w http.ResponseWriter, status int, html string) {
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.WriteHeader(status)
	io.WriteString(w, html)
}

func redirect(w http.ResponseWriter, location string, status int) {
	w.Header().Set("Location", location)
	w.WriteHeader(status)
}

func (s *Service) fail(w http.ResponseWriter, errorCode string, status int) {
	s.logReject(errorCode)
	writeJSON(w, status, map[string]string{"error": errorCode})
}

func internalError(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
	w.WriteHeader(http.StatusInternalServerError)
	io.WriteString(w, "Internal Server Error")
}

func notFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
	w.WriteHeader(http.StatusNotFound)
	io.WriteString(w, "404 Not Found")
}

func (s *Service) readBodyOrFail(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	data, err := readLimited(r)
	if errors.Is(err, errBodyTooLarge) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request_too_large"})
		return nil, false
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return nil, false
	}
	return data, true
}

func decodeObject(data []byte) (map[string]any, bool) {
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return nil, false
	}
	object, ok := value.(map[string]any)
	if !ok || object == nil {
		return nil, false
	}
	return object, true
}

func fieldString(object map[string]any, key string) (string, bool) {
	value, ok := object[key]
	if !ok {
		return "", false
	}
	text, ok := value.(string)
	if !ok {
		return "", false
	}
	n := jsLen(text)
	if n < 1 || n > 2048 {
		return "", false
	}
	return text, true
}

func optString(object map[string]any, key string) (*string, bool) {
	value, ok := object[key]
	if !ok {
		return nil, true
	}
	text, ok := value.(string)
	if !ok {
		return nil, false
	}
	n := jsLen(text)
	if n < 1 || n > 2048 {
		return nil, false
	}
	return &text, true
}

func (s *Service) readFormOrFail(w http.ResponseWriter, r *http.Request) (map[string]string, bool) {
	contentType := r.Header.Get("Content-Type")
	mediaType := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	switch mediaType {
	case "application/x-www-form-urlencoded":
		data, ok := s.readBodyOrFail(w, r)
		if !ok {
			return nil, false
		}
		values, _ := url.ParseQuery(string(data))
		form := make(map[string]string, len(values))
		for key, list := range values {
			if len(list) > 0 {
				form[key] = list[len(list)-1]
			}
		}
		return form, true
	case "multipart/form-data":
		data, ok := s.readBodyOrFail(w, r)
		if !ok {
			return nil, false
		}
		_, params, err := mime.ParseMediaType(contentType)
		if err != nil || params["boundary"] == "" {
			s.fail(w, "invalid_request", http.StatusBadRequest)
			return nil, false
		}
		r.Body = io.NopCloser(bytes.NewReader(data))
		r.ContentLength = int64(len(data))
		if err := r.ParseMultipartForm(maxBody); err != nil {
			s.fail(w, "invalid_request", http.StatusBadRequest)
			return nil, false
		}
		form := make(map[string]string)
		if r.MultipartForm != nil {
			for key, list := range r.MultipartForm.Value {
				if len(list) > 0 {
					form[key] = list[len(list)-1]
				}
			}
		}
		return form, true
	default:
		return map[string]string{}, true
	}
}

func (s *Service) bearer(r *http.Request) string {
	match := bearerRe.FindStringSubmatch(r.Header.Get("Authorization"))
	if match == nil {
		return ""
	}
	return match[1]
}

var bearerRe = regexp.MustCompile(`^Bearer ([^\s]+)$`)

// ---------------------------------------------------------------------------
// Rate limiting

type limiter struct {
	s           *Service
	key         string
	globalKey   string
	limit       int
	globalLimit int
	hasGlobal   bool
	limited     bool
}

func (s *Service) rate(r *http.Request, scope string, globalLimit int, limit int) *limiter {
	address := s.remoteAddress(r)
	key := scope + ":ip:" + address
	globalKey := scope + ":global"
	l := &limiter{s: s, key: key, globalKey: globalKey, limit: limit, globalLimit: globalLimit, hasGlobal: globalLimit >= 0}
	if l.recent(key) >= limit || (l.hasGlobal && l.recent(globalKey) >= globalLimit) {
		l.limited = true
	}
	return l
}

func (s *Service) remoteAddress(r *http.Request) string {
	address := "unknown"
	if r.RemoteAddr != "" {
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			address = host
		} else {
			address = r.RemoteAddr
		}
	}
	if s.cfg.TrustProxy {
		forwardedHeader := strings.Join(r.Header.Values("X-Forwarded-For"), ", ")
		parts := strings.Split(forwardedHeader, ",")
		forwarded := strings.TrimSpace(parts[len(parts)-1])
		if net.ParseIP(forwarded) != nil {
			address = forwarded
		}
	}
	return address
}

func (s *Service) recentCount(key string) int {
	now := s.nowMillis()
	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	count := 0
	for _, t := range s.attempts[key] {
		if t > now-60_000 {
			count++
		}
	}
	return count
}

func (l *limiter) recent(key string) int {
	return l.s.recentCount(key)
}

func (l *limiter) failure() {
	s := l.s
	s.attemptsMu.Lock()
	defer s.attemptsMu.Unlock()
	recordedAt := s.nowMillis()
	keys := []string{l.key}
	if l.hasGlobal {
		keys = append(keys, l.globalKey)
	}
	for _, key := range keys {
		entries := s.attempts[key]
		filtered := entries[:0]
		for _, t := range entries {
			if t > recordedAt-60_000 {
				filtered = append(filtered, t)
			}
		}
		s.attempts[key] = append(filtered, recordedAt)
	}
}

// ---------------------------------------------------------------------------
// Routing

func (s *Service) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/healthz":
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case r.Method == http.MethodGet && path == "/.well-known/jwks.json":
		writeJSON(w, http.StatusOK, map[string]any{"keys": s.jwksKeys})
	case r.Method == http.MethodGet && path == "/v1/desktop/auth/authorize":
		s.handleAuthorizeGet(w, r)
	case r.Method == http.MethodPost && path == "/v1/desktop/auth/authorize":
		s.handleAuthorizePost(w, r)
	case r.Method == http.MethodGet && path == "/v1/desktop/auth/upstream/callback":
		s.handleUpstreamCallback(w, r)
	case r.Method == http.MethodPost && path == "/v1/desktop/auth/session":
		s.handleSession(w, r)
	case r.Method == http.MethodPost && path == "/v1/desktop/auth/refresh":
		s.handleRefresh(w, r)
	case r.Method == http.MethodPost && path == "/v1/desktop/auth/capabilities":
		s.handleCapabilities(w, r)
	case r.Method == http.MethodPost && path == "/v1/desktop/auth/org":
		s.handleOrg(w, r)
	case r.Method == http.MethodPost && path == "/v1/desktop/auth/profile":
		s.handleProfile(w, r)
	case r.Method == http.MethodPost && path == "/v1/desktop/auth/logout":
		s.handleLogout(w, r)
	case r.Method == http.MethodPost && path == "/v1/desktop/auth/relay-token":
		s.handleRelayToken(w, r)
	case r.Method == http.MethodPost && path == "/v1/desktop/auth/connector-token":
		s.handleConnectorToken(w, r)
	case strings.HasPrefix(path, "/v1/desktop/auth/clients/") && r.Method == http.MethodGet:
		clientID := strings.TrimPrefix(path, "/v1/desktop/auth/clients/")
		if clientID == "" || strings.Contains(clientID, "/") {
			notFound(w)
			return
		}
		s.handleClientProbe(w, clientID)
	case path == "/v1/server-sign-in/requests" && r.Method == http.MethodPost:
		s.handleSignInStart(w, r)
	case path == "/v1/server-sign-in/requests/poll" && r.Method == http.MethodPost:
		s.handleSignInPoll(w, r)
	case path == "/v1/server-sign-in/requests/close" && r.Method == http.MethodPost:
		s.handleSignInClose(w, r)
	case path == "/v1/server-sign-in/approve" && r.Method == http.MethodGet:
		s.handleSignInApprovePage(w, r)
	case path == "/v1/server-sign-in/approve" && r.Method == http.MethodPost:
		s.handleSignInApprove(w, r)
	case path == "/v1/desktop/auth/server-sign-in/code" && r.Method == http.MethodGet:
		s.handleSignInCodePage(w)
	default:
		notFound(w)
	}
}

// ---------------------------------------------------------------------------
// Authorize

type AuthParams struct {
	ClientID            string `json:"client_id"`
	ResponseType        string `json:"response_type"`
	RedirectURI         string `json:"redirect_uri"`
	Nonce               string `json:"nonce"`
	State               string `json:"state"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	LocalProfileID      string `json:"local_profile_id"`
}

var codeChallengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func (s *Service) validateAuth(p *AuthParams) bool {
	if p.ClientID != s.cfg.ClientID || p.ResponseType != "code" || p.CodeChallengeMethod != "S256" {
		return false
	}
	for _, value := range []string{p.ClientID, p.RedirectURI, p.Nonce, p.State, p.LocalProfileID} {
		n := jsLen(value)
		if n < 1 || n > 2048 {
			return false
		}
	}
	if !codeChallengeRe.MatchString(p.CodeChallenge) {
		return false
	}
	u, err := url.Parse(p.RedirectURI)
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") || !strings.EqualFold(u.Hostname(), "127.0.0.1") {
		return false
	}
	port := u.Port()
	if port == "" {
		return false
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 0 || portNumber > 65535 {
		return false
	}
	if u.User != nil {
		password, _ := u.User.Password()
		if u.User.Username() != "" || password != "" {
			return false
		}
	}
	if u.EscapedPath() != "/auth/callback" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return true
}

func (s *Service) validAuthQuery(query url.Values) (*AuthParams, bool) {
	get := func(key string) (string, bool) {
		values, ok := query[key]
		if !ok || len(values) == 0 {
			return "", false
		}
		return values[0], true
	}
	p := &AuthParams{}
	var ok bool
	if p.ClientID, ok = get("client_id"); !ok {
		return nil, false
	}
	if p.ResponseType, ok = get("response_type"); !ok {
		return nil, false
	}
	if p.RedirectURI, ok = get("redirect_uri"); !ok {
		return nil, false
	}
	if p.Nonce, ok = get("nonce"); !ok {
		return nil, false
	}
	if p.State, ok = get("state"); !ok {
		return nil, false
	}
	if p.CodeChallenge, ok = get("code_challenge"); !ok {
		return nil, false
	}
	if p.CodeChallengeMethod, ok = get("code_challenge_method"); !ok {
		return nil, false
	}
	if p.LocalProfileID, ok = get("local_profile_id"); !ok {
		return nil, false
	}
	if !s.validateAuth(p) {
		return nil, false
	}
	return p, true
}

func (s *Service) completeLogin(p *AuthParams, identity Identity) (string, error) {
	code, err := token()
	if err != nil {
		return "", err
	}
	upstreamIssuer := ""
	if s.cfg.Upstream != nil {
		upstreamIssuer = s.cfg.Upstream.Issuer
	}
	verified := 0
	if strings.HasPrefix(identity.UserID, hash(upstreamIssuer)+":") {
		verified = 1
	}
	_, err = s.db.Exec(
		"INSERT INTO codes (hash,challenge,nonce,state,redirect,profile,expires,user_id,email,name,email_verified) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
		hash(code), p.CodeChallenge, p.Nonce, p.State, p.RedirectURI, p.LocalProfileID, s.nowMillis()+codeTTL,
		identity.UserID, identity.Email, identity.Name, verified,
	)
	if err != nil {
		return "", err
	}
	target, err := url.Parse(p.RedirectURI)
	if err != nil {
		return "", err
	}
	query := target.Query()
	query.Set("code", code)
	query.Set("state", p.State)
	target.RawQuery = query.Encode()
	return target.String(), nil
}

func (s *Service) handleAuthorizeGet(w http.ResponseWriter, r *http.Request) {
	params, ok := s.validAuthQuery(r.URL.Query())
	if !ok {
		s.fail(w, "invalid_request", http.StatusBadRequest)
		return
	}
	if s.oidc != nil && !(s.cfg.Upstream != nil && s.cfg.Upstream.KeepSecretLogin && s.cfg.Secret != "" && r.URL.Query().Get("secret_login") == "true") {
		limiter := s.rate(r, "authorize", -1, 30)
		if limiter.limited {
			s.audit("authorize_rate_limited")
			s.fail(w, "rate_limited", http.StatusTooManyRequests)
			return
		}
		limiter.failure()
		s.db.Exec("DELETE FROM upstream_states WHERE expires<=?", s.nowMillis())
		pending := s.countRows("SELECT COUNT(*) FROM upstream_states")
		if pending >= 10000 {
			s.audit("authorize_capacity")
			s.fail(w, "upstream_busy", http.StatusServiceUnavailable)
			return
		}
		stateToken, err := token()
		if err != nil {
			internalError(w)
			return
		}
		verifier, err := token()
		if err != nil {
			internalError(w)
			return
		}
		nonce, err := token()
		if err != nil {
			internalError(w)
			return
		}
		authorizeURL, err := s.oidc.Authorize(stateToken, nonce, hash(verifier))
		if err != nil {
			s.audit("upstream_unavailable")
			s.fail(w, "upstream_unavailable", http.StatusUnauthorized)
			return
		}
		current := s.countRows("SELECT COUNT(*) FROM upstream_states")
		if current >= 10000 {
			s.audit("authorize_capacity")
			s.fail(w, "upstream_busy", http.StatusServiceUnavailable)
			return
		}
		encoded, err := json.Marshal(params)
		if err != nil {
			internalError(w)
			return
		}
		if _, err := s.db.Exec(
			"INSERT INTO upstream_states VALUES (?,?,?,?,?)",
			hash(stateToken), string(encoded), verifier, nonce, s.nowMillis()+codeTTL,
		); err != nil {
			internalError(w)
			return
		}
		w.Header().Set("Referrer-Policy", "no-referrer")
		redirect(w, authorizeURL, http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self' http://127.0.0.1:*; base-uri 'none'; frame-ancestors 'none'")
	writeHTML(w, http.StatusOK, "<!doctype html><title>Orca sign in</title><h1>Orca sign in</h1><form method=\"post\"><label>Admin secret <input type=\"password\" name=\"secret\" required autofocus></label><button>Sign in</button></form>")
}

func (s *Service) countRows(query string) int {
	var count int
	if err := s.db.QueryRow(query).Scan(&count); err != nil {
		return 0
	}
	return count
}

func (s *Service) handleAuthorizePost(w http.ResponseWriter, r *http.Request) {
	params, ok := s.validAuthQuery(r.URL.Query())
	if !ok {
		s.fail(w, "invalid_request", http.StatusBadRequest)
		return
	}
	if s.cfg.Upstream != nil && (!s.cfg.Upstream.KeepSecretLogin || s.cfg.Secret == "") {
		s.fail(w, "invalid_credentials", http.StatusUnauthorized)
		return
	}
	limiter := s.rate(r, "login", 100, 10)
	if limiter.limited {
		s.fail(w, "rate_limited", http.StatusTooManyRequests)
		return
	}
	form, ok := s.readFormOrFail(w, r)
	if !ok {
		return
	}
	secret, present := form["secret"]
	if !present || !equal(secret, s.cfg.Secret) {
		limiter.failure()
		s.audit("secret_invalid")
		s.fail(w, "invalid_credentials", http.StatusUnauthorized)
		return
	}
	s.audit("secret_login_success")
	location, err := s.completeLogin(params, Identity{UserID: s.cfg.UserID, Email: s.cfg.Email, Name: ""})
	if err != nil {
		internalError(w)
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	redirect(w, location, http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// Upstream callback

type upstreamStateRow struct {
	Params   string
	Verifier string
	Nonce    string
	Expires  int64
}

func (s *Service) handleUpstreamCallback(w http.ResponseWriter, r *http.Request) {
	limiter := s.rate(r, "callback", -1, 10)
	if limiter.limited {
		s.audit("callback_rate_limited")
		s.fail(w, "rate_limited", http.StatusTooManyRequests)
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	var row *upstreamStateRow
	if state != "" && len(state) <= 2048 {
		var params, verifier, nonce string
		var expires int64
		err := s.db.QueryRow(
			"DELETE FROM upstream_states WHERE hash=? RETURNING params,verifier,nonce,expires",
			hash(state),
		).Scan(&params, &verifier, &nonce, &expires)
		if err == nil {
			row = &upstreamStateRow{Params: params, Verifier: verifier, Nonce: nonce, Expires: expires}
		}
	}
	if s.oidc == nil || row == nil || row.Expires <= s.nowMillis() {
		limiter.failure()
		s.audit("callback_invalid_state")
		s.fail(w, "invalid_grant", http.StatusUnauthorized)
		return
	}
	var params AuthParams
	if err := json.Unmarshal([]byte(row.Params), &params); err != nil || !s.validateAuth(&params) {
		limiter.failure()
		s.audit("callback_invalid_state")
		s.fail(w, "invalid_grant", http.StatusUnauthorized)
		return
	}
	reject := func(reason string, cancelled bool) {
		if !cancelled {
			limiter.failure()
		}
		s.audit(reason)
		target, err := url.Parse(params.RedirectURI)
		if err != nil {
			internalError(w)
			return
		}
		query := target.Query()
		if cancelled {
			query.Set("error", "access_denied")
		} else {
			query.Set("error", "invalid_grant")
		}
		query.Set("state", params.State)
		target.RawQuery = query.Encode()
		w.Header().Set("Referrer-Policy", "no-referrer")
		redirect(w, target.String(), http.StatusSeeOther)
	}
	if queryError := r.URL.Query().Get("error"); queryError != "" {
		reject("upstream_authorization_error", queryError == "access_denied")
		return
	}
	if code == "" || len(code) > 2048 {
		reject("callback_invalid_code", false)
		return
	}
	identity, err := s.oidc.Exchange(code, row.Verifier, row.Nonce)
	if err != nil {
		known := map[string]bool{
			"invalid_identity":         true,
			"invalid_authorized_party": true,
			"invalid_userinfo":         true,
			"email_unverified":         true,
			"email_not_allowed":        true,
		}
		reason := "upstream_validation_failed"
		if known[err.Error()] {
			reason = err.Error()
		}
		reject(reason, false)
		return
	}
	s.audit("upstream_login_success")
	location, err := s.completeLogin(&params, *identity)
	if err != nil {
		internalError(w)
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	redirect(w, location, http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// Session exchange / refresh / profile / logout

var verifierRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
var relayHostIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16}$`)
var publicKeyRe = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

type sessionInput struct {
	Code           string
	CodeVerifier   string
	Nonce          string
	State          string
	RedirectURI    string
	LocalProfileID string
}

func (s *Service) handleSession(w http.ResponseWriter, r *http.Request) {
	data, ok := s.readBodyOrFail(w, r)
	if !ok {
		return
	}
	object, objectOK := decodeObject(data)

	var codeValue string
	codeOK := false
	if objectOK {
		codeValue, codeOK = fieldString(object, "code")
	}
	var row *codeRow
	if codeOK {
		var takeErr error
		row, takeErr = s.takeCode(s.db, hash(codeValue))
		if takeErr != nil {
			internalError(w)
			return
		}
	}

	inputOK := objectOK
	var input sessionInput
	if inputOK {
		var valid bool
		input.Code, valid = fieldString(object, "code")
		inputOK = inputOK && valid
	}
	if inputOK {
		var valid bool
		input.CodeVerifier, valid = fieldString(object, "codeVerifier")
		inputOK = inputOK && valid && verifierRe.MatchString(input.CodeVerifier)
	}
	if inputOK {
		var valid bool
		input.Nonce, valid = fieldString(object, "nonce")
		inputOK = inputOK && valid
	}
	if inputOK {
		var valid bool
		input.State, valid = fieldString(object, "state")
		inputOK = inputOK && valid
	}
	if inputOK {
		var valid bool
		input.RedirectURI, valid = fieldString(object, "redirectUri")
		inputOK = inputOK && valid
	}
	if inputOK {
		var valid bool
		input.LocalProfileID, valid = fieldString(object, "localProfileId")
		inputOK = inputOK && valid
	}
	if !inputOK {
		s.fail(w, "invalid_request", http.StatusBadRequest)
		return
	}

	if row == nil || row.Expires < s.nowMillis() ||
		!equal(row.Challenge, hash(input.CodeVerifier)) ||
		!equal(row.Nonce, input.Nonce) ||
		!equal(row.State, input.State) ||
		row.Redirect != input.RedirectURI ||
		row.Profile != input.LocalProfileID {
		s.fail(w, "invalid_grant", http.StatusUnauthorized)
		return
	}
	sess := &Session{
		ID:            newUUID(),
		Profile:       newUUID(),
		Expires:       s.nowMillis() + refreshTTL,
		Revoked:       0,
		UserID:        row.UserID,
		Email:         row.Email,
		Name:          row.Name,
		EmailVerified: row.EmailVerified,
	}
	if !s.identityAllowed(sess) {
		s.audit("session_identity_denied")
		s.fail(w, "invalid_grant", http.StatusUnauthorized)
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		internalError(w)
		return
	}
	if err := insertSession(tx, sess); err != nil {
		tx.Rollback()
		internalError(w)
		return
	}
	result, err := s.issue(tx, sess)
	if err != nil {
		tx.Rollback()
		internalError(w)
		return
	}
	if err := tx.Commit(); err != nil {
		internalError(w)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Service) handleRefresh(w http.ResponseWriter, r *http.Request) {
	data, ok := s.readBodyOrFail(w, r)
	if !ok {
		return
	}
	object, objectOK := decodeObject(data)
	refreshToken, valid := "", false
	if objectOK {
		refreshToken, valid = fieldString(object, "refreshToken")
	}
	if !valid {
		s.fail(w, "invalid_request", http.StatusBadRequest)
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		internalError(w)
		return
	}
	row := tx.QueryRow(
		"SELECT "+sessionColumns+", r.used, r.rotated_at, r.successor FROM refresh r JOIN sessions s ON s.id=r.session WHERE r.hash=?",
		hash(refreshToken),
	)
	var sess Session
	var used int
	var rotatedAt sql.NullInt64
	var successor sql.NullString
	scanErr := row.Scan(&sess.ID, &sess.Profile, &sess.Expires, &sess.Revoked, &sess.UserID, &sess.Email, &sess.Name, &sess.EmailVerified, &used, &rotatedAt, &successor)
	if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
		tx.Rollback()
		internalError(w)
		return
	}
	if errors.Is(scanErr, sql.ErrNoRows) || sess.Revoked != 0 || sess.Expires < s.nowMillis() {
		tx.Commit()
		s.fail(w, "invalid_grant", http.StatusUnauthorized)
		return
	}
	if !s.identityAllowed(&sess) {
		tx.Commit()
		s.audit("session_identity_denied")
		s.fail(w, "invalid_grant", http.StatusUnauthorized)
		return
	}
	if used != 0 {
		if rotatedAt.Valid && rotatedAt.Int64+60_000 >= s.nowMillis() && successor.Valid && successor.String != "" {
			next, err := s.unseal(successor.String)
			if err != nil {
				tx.Commit()
				s.fail(w, "invalid_grant", http.StatusUnauthorized)
				return
			}
			var successorUsed int
			var successorSuccessor sql.NullString
			successorFound := true
			scan := tx.QueryRow("SELECT used, successor FROM refresh WHERE hash=? AND session=?", hash(next), sess.ID).Scan(&successorUsed, &successorSuccessor)
			if errors.Is(scan, sql.ErrNoRows) {
				successorFound = false
			} else if scan != nil {
				tx.Rollback()
				internalError(w)
				return
			}
			for successorFound && successorUsed != 0 && successorSuccessor.Valid && successorSuccessor.String != "" {
				next, err = s.unseal(successorSuccessor.String)
				if err != nil {
					tx.Commit()
					s.fail(w, "invalid_grant", http.StatusUnauthorized)
					return
				}
				scan = tx.QueryRow("SELECT used, successor FROM refresh WHERE hash=? AND session=?", hash(next), sess.ID).Scan(&successorUsed, &successorSuccessor)
				if errors.Is(scan, sql.ErrNoRows) {
					successorFound = false
				} else if scan != nil {
					tx.Rollback()
					internalError(w)
					return
				}
			}
			if successorFound && successorUsed == 0 {
				accessToken, err := token()
				if err != nil {
					tx.Rollback()
					internalError(w)
					return
				}
				expiresAt := s.nowMillis() + accessTTL
				if _, err := tx.Exec("INSERT INTO access VALUES (?,?,?)", hash(accessToken), sess.ID, expiresAt); err != nil {
					tx.Rollback()
					internalError(w)
					return
				}
				info := s.info(&sess)
				result := SessionResponse{
					AccessToken:   accessToken,
					RefreshToken:  next,
					ExpiresAt:     expiresAt,
					Cloud:         info.Cloud,
					Organizations: info.Organizations,
					Capabilities:  info.Capabilities,
				}
				if err := tx.Commit(); err != nil {
					internalError(w)
					return
				}
				writeJSON(w, http.StatusOK, result)
				return
			}
		}
		if _, err := tx.Exec("UPDATE sessions SET revoked=1 WHERE id=?", sess.ID); err != nil {
			tx.Rollback()
			internalError(w)
			return
		}
		if err := tx.Commit(); err != nil {
			internalError(w)
			return
		}
		s.fail(w, "refresh_token_reuse", http.StatusUnauthorized)
		return
	}
	result, err := s.issue(tx, &sess)
	if err != nil {
		tx.Rollback()
		internalError(w)
		return
	}
	sealed, err := s.seal(result.RefreshToken)
	if err != nil {
		tx.Rollback()
		internalError(w)
		return
	}
	if _, err := tx.Exec("UPDATE refresh SET used=1, rotated_at=?, successor=? WHERE hash=?", s.nowMillis(), sealed, hash(refreshToken)); err != nil {
		tx.Rollback()
		internalError(w)
		return
	}
	if err := tx.Commit(); err != nil {
		internalError(w)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Service) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	sess, err := s.getSession(s.db, s.bearer(r))
	if err != nil {
		internalError(w)
		return
	}
	if sess != nil && s.identityAllowed(sess) {
		writeJSON(w, http.StatusOK, s.info(sess))
		return
	}
	s.fail(w, "unauthorized", http.StatusUnauthorized)
}

func (s *Service) handleOrg(w http.ResponseWriter, r *http.Request) {
	sess, err := s.getSession(s.db, s.bearer(r))
	if err != nil {
		internalError(w)
		return
	}
	if sess != nil {
		s.fail(w, "organization_not_found", http.StatusForbidden)
		return
	}
	s.fail(w, "unauthorized", http.StatusUnauthorized)
}

func (s *Service) handleProfile(w http.ResponseWriter, r *http.Request) {
	data, ok := s.readBodyOrFail(w, r)
	if !ok {
		return
	}
	object, objectOK := decodeObject(data)
	refreshToken, refreshOK := "", false
	orgID, orgOK := (*string)(nil), true
	if objectOK {
		refreshToken, refreshOK = fieldString(object, "refreshToken")
		orgID, orgOK = optString(object, "orgId")
		if _, nameOK := optString(object, "name"); !nameOK {
			objectOK = false
		}
	}
	inputOK := objectOK && refreshOK && orgOK

	tx, err := s.db.Begin()
	if err != nil {
		internalError(w)
		return
	}
	sess, err := s.getSession(tx, s.bearer(r))
	if err != nil {
		tx.Rollback()
		internalError(w)
		return
	}
	if sess == nil {
		tx.Commit()
		s.fail(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !s.identityAllowed(sess) {
		tx.Commit()
		s.audit("session_identity_denied")
		s.fail(w, "invalid_grant", http.StatusUnauthorized)
		return
	}
	if !inputOK {
		tx.Commit()
		s.fail(w, "invalid_request", http.StatusBadRequest)
		return
	}
	if orgID != nil {
		tx.Commit()
		s.fail(w, "organization_not_found", http.StatusForbidden)
		return
	}
	var sessionID string
	scanErr := tx.QueryRow("SELECT session FROM refresh WHERE hash=? AND used=0", hash(refreshToken)).Scan(&sessionID)
	if scanErr != nil || sessionID != sess.ID {
		if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
			tx.Rollback()
			internalError(w)
			return
		}
		tx.Commit()
		s.fail(w, "invalid_grant", http.StatusUnauthorized)
		return
	}
	next := *sess
	next.ID = newUUID()
	next.Profile = newUUID()
	next.Revoked = 0
	if err := insertSession(tx, &next); err != nil {
		tx.Rollback()
		internalError(w)
		return
	}
	result, err := s.issue(tx, &next)
	if err != nil {
		tx.Rollback()
		internalError(w)
		return
	}
	if err := tx.Commit(); err != nil {
		internalError(w)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Service) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess, err := s.getSession(s.db, s.bearer(r))
	if err != nil {
		internalError(w)
		return
	}
	data, ok := s.readBodyOrFail(w, r)
	if !ok {
		return
	}
	object, objectOK := decodeObject(data)
	refreshToken, valid := "", false
	if objectOK {
		refreshToken, valid = fieldString(object, "refreshToken")
	}
	if sess == nil {
		s.fail(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !valid {
		s.fail(w, "invalid_request", http.StatusBadRequest)
		return
	}
	var sessionID string
	scanErr := s.db.QueryRow("SELECT session FROM refresh WHERE hash=?", hash(refreshToken)).Scan(&sessionID)
	if scanErr != nil || sessionID != sess.ID {
		if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
			internalError(w)
			return
		}
		s.fail(w, "invalid_grant", http.StatusUnauthorized)
		return
	}
	if _, err := s.db.Exec("UPDATE sessions SET revoked=1 WHERE id=?", sess.ID); err != nil {
		internalError(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleRelayToken(w http.ResponseWriter, r *http.Request) {
	data, ok := s.readBodyOrFail(w, r)
	if !ok {
		return
	}
	object, objectOK := decodeObject(data)
	relayHostID, relayOK := "", false
	hostPublicKey, keyOK := "", false
	if objectOK {
		relayHostID, relayOK = fieldString(object, "relayHostId")
		hostPublicKey, keyOK = fieldString(object, "hostPublicKeyB64")
	}
	if !objectOK || !relayOK || !relayHostIDRe.MatchString(relayHostID) || !keyOK {
		s.fail(w, "invalid_request", http.StatusBadRequest)
		return
	}
	sess, err := s.getSession(s.db, s.bearer(r))
	if err != nil {
		internalError(w)
		return
	}
	if sess == nil || !s.identityAllowed(sess) {
		s.fail(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !publicKeyRe.MatchString(hostPublicKey) {
		s.fail(w, "invalid_public_key", http.StatusBadRequest)
		return
	}
	key, err := base64.StdEncoding.DecodeString(hostPublicKey)
	if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != hostPublicKey {
		s.fail(w, "invalid_public_key", http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256(key)
	hostID := base64.RawURLEncoding.EncodeToString(sum[:])[:16]
	if !equal(hostID, relayHostID) {
		s.fail(w, "host_id_mismatch", http.StatusBadRequest)
		return
	}
	exp := s.nowMillis()/1000 + 300
	iat := s.nowMillis() / 1000
	subject := s.cfg.UserID
	if sess.UserID.Valid {
		subject = sess.UserID.String
	}
	claims := jwt.MapClaims{
		"prof":        sess.Profile,
		"relayHostId": hostID,
		"purpose":     "host-control",
		"sub":         subject,
		"iss":         s.cfg.Issuer,
		"aud":         "orca-relay",
		"iat":         iat,
		"exp":         exp,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = s.kid
	relayToken, err := token.SignedString(s.privateKey)
	if err != nil {
		internalError(w)
		return
	}
	if s.beforeRelayTokenRecheck != nil {
		s.beforeRelayTokenRecheck()
	}
	current, err := s.getSession(s.db, s.bearer(r))
	if err != nil {
		internalError(w)
		return
	}
	if current == nil || !s.identityAllowed(current) {
		s.fail(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"relayToken": relayToken, "expiresAt": exp * 1000})
}

func (s *Service) handleConnectorToken(w http.ResponseWriter, r *http.Request) {
	sess, err := s.getSession(s.db, s.bearer(r))
	if err != nil {
		internalError(w)
		return
	}
	if sess != nil {
		s.fail(w, "connector_disabled", http.StatusNotImplemented)
		return
	}
	s.fail(w, "unauthorized", http.StatusUnauthorized)
}

// ---------------------------------------------------------------------------
// Refresh token successor sealing (AES-256-GCM)

func (s *Service) seal(value string) (string, error) {
	block, err := aes.NewCipher(s.aesKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, iv, []byte(value), nil)
	out := make([]byte, 0, 12+len(sealed))
	out = append(out, iv...)
	out = append(out, sealed[len(sealed)-gcm.Overhead():]...)
	out = append(out, sealed[:len(sealed)-gcm.Overhead()]...)
	return base64.RawURLEncoding.EncodeToString(out), nil
}

func (s *Service) unseal(value string) (string, error) {
	bytes, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return "", err
	}
	if len(bytes) < 12+16 {
		return "", errors.New("invalid sealed value")
	}
	block, err := aes.NewCipher(s.aesKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := bytes[:12]
	tag := bytes[12:28]
	ciphertext := bytes[28:]
	combined := append(append([]byte{}, ciphertext...), tag...)
	plain, err := gcm.Open(nil, iv, combined, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// jsTruthy mirrors JavaScript truthiness for JSON values.
func jsTruthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case float64:
		return v != 0
	case json.Number:
		f, err := v.Float64()
		return err != nil || f != 0
	default:
		return true
	}
}
