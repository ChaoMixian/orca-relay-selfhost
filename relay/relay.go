package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// wsConn serialises writes (gorilla allows one concurrent writer) and makes
// close idempotent.
type wsConn struct {
	conn   *websocket.Conn
	mu     sync.Mutex
	closed atomic.Bool
}

func newWSConn(c *websocket.Conn) *wsConn { return &wsConn{conn: c} }

func (c *wsConn) sendJSON(v any) error {
	raw, err := jsonMarshal(v)
	if err != nil {
		return err
	}
	return c.write(websocket.TextMessage, raw)
}

func (c *wsConn) write(messageType int, data []byte) error {
	if c.closed.Load() {
		return errors.New("socket closed")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return c.conn.WriteMessage(messageType, data)
}

func (c *wsConn) sendControlMessage(messageType int, data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn.WriteControl(messageType, data, time.Now().Add(time.Second))
}

func (c *wsConn) closeWith(code int, reason string) {
	if c.closed.Swap(true) {
		return
	}
	_ = c.sendControlMessage(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason))
	_ = c.conn.Close()
}

func (c *wsConn) readFirst(deadline time.Duration) (int, []byte, error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(deadline))
	messageType, data, err := c.conn.ReadMessage()
	_ = c.conn.SetReadDeadline(time.Time{})
	return messageType, data, err
}

// relay owns live host sessions and the pending phone attachments.
type relay struct {
	cfg      *Config
	store    *store
	verifier *tokenVerifier

	mu            sync.Mutex
	sessions      map[string]*hostSession
	pendingOwners map[string]*hostSession
	floors        map[string]uint64
	hostReasons   map[string]string
	activation    sync.Mutex
}

func newRelay(cfg *Config, st *store, verifier *tokenVerifier) *relay {
	return &relay{
		cfg:           cfg,
		store:         st,
		verifier:      verifier,
		sessions:      map[string]*hostSession{},
		pendingOwners: map[string]*hostSession{},
		floors:        map[string]uint64{},
		hostReasons:   map[string]string{},
	}
}

func sessionKey(userID, hostID string) string { return userID + "\x00" + hostID }

func nowMs() int64 { return time.Now().UnixMilli() }

// ---- HTTP -------------------------------------------------------------------

func (r *relay) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, req *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "connectionCapacityProtocol": 2})
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, req *http.Request) {
		if !r.verifier.hasKeys() || !r.store.Ready() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "dependency_unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("/v1/regions", r.handleRegions)
	mux.HandleFunc("/v1/assign", r.handleAssign)
	mux.HandleFunc("/v1/resolve", r.handleResolve)
	mux.HandleFunc("/v1/host/control", r.handleHostControl)
	mux.HandleFunc("/v1/host/data/", r.handleHostData)
	mux.HandleFunc("/v1/connect/", r.handlePhoneConnect)
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		http.NotFound(w, req)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (r *relay) handleRegions(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		http.NotFound(w, req)
		return
	}
	if r.cfg.Role == "cell" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "director_only"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"v": 1,
		"regions": []any{
			map[string]any{"region": r.cfg.Region, "probeOrigins": []string{r.cfg.CellURL}},
		},
	})
}

type assignmentRequest struct {
	V               int    `json:"v"`
	RelayHostID     string `json:"relayHostId"`
	Reconnect       bool   `json:"reconnect"`
	PreferredRegion string `json:"preferredRegion"`
}

type assignmentResponse struct {
	V               int    `json:"v"`
	CellURL         string `json:"cellUrl"`
	AssignmentEpoch uint64 `json:"assignmentEpoch"`
	Lease           string `json:"lease"`
}

type resolveRequest struct {
	V           int    `json:"v"`
	RelayHostID string `json:"relayHostId"`
	ResumeToken string `json:"resumeToken"`
}

func bearerToken(header string) string {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return ""
	}
	token := strings.TrimSpace(header[len(prefix):])
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return ""
	}
	return token
}

func readLimitedJSON(w http.ResponseWriter, req *http.Request, out any) bool {
	body := http.MaxBytesReader(w, req.Body, 4*1024)
	if err := json.NewDecoder(body).Decode(out); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return false
	}
	return true
}

func (r *relay) handleAssign(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if r.cfg.Role == "cell" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "director_only"})
		return
	}
	token := bearerToken(req.Header.Get("Authorization"))
	if token == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
		return
	}
	claims, err := r.verifier.Verify(token)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
		return
	}
	var body assignmentRequest
	if !readLimitedJSON(w, req, &body) {
		return
	}
	if body.V != 1 || len(body.RelayHostID) != 16 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if body.RelayHostID != claims.RelayHostID {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "host_identity_mismatch"})
		return
	}
	placed, err := r.store.Place(claims.Sub, claims.RelayHostID, r.cfg.CellID, r.cfg.CellURL, nowMs())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "assignment_temporarily_unavailable"})
		return
	}
	lease, err := r.signLease(claims.Sub, claims.RelayHostID, placed)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "lease_signing_failed"})
		return
	}
	writeJSON(w, http.StatusOK, assignmentResponse{
		V:               1,
		CellURL:         placed.CellURL,
		AssignmentEpoch: placed.Epoch,
		Lease:           lease,
	})
}

func (r *relay) handleResolve(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.NotFound(w, req)
		return
	}
	if r.cfg.Role == "cell" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "director_only"})
		return
	}
	var body resolveRequest
	if !readLimitedJSON(w, req, &body) {
		return
	}
	if body.V != 1 || len(body.RelayHostID) != 16 || body.ResumeToken == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	userID, _, ok := r.store.ResolveResume(body.RelayHostID, body.ResumeToken, nowMs())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_credential"})
		return
	}
	row := r.store.Assignment(userID, body.RelayHostID)
	if row == nil {
		placed, err := r.store.Place(userID, body.RelayHostID, r.cfg.CellID, r.cfg.CellURL, nowMs())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "assignment_temporarily_unavailable"})
			return
		}
		row = placed
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"v":               1,
		"cellUrl":         row.CellURL,
		"assignmentEpoch": row.Epoch,
		"leaseExpiresAt":  row.LeaseExpiresAt,
	})
}

// ---- upgrades ---------------------------------------------------------------

var upgrader = websocket.Upgrader{
	ReadBufferSize:  32 * 1024,
	WriteBufferSize: 32 * 1024,
	CheckOrigin:     func(*http.Request) bool { return true },
}

func upgrade(w http.ResponseWriter, req *http.Request) (*wsConn, bool) {
	if req.URL.RawQuery != "" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return nil, false
	}
	conn, err := upgrader.Upgrade(w, req, nil)
	if err != nil {
		return nil, false
	}
	conn.SetReadLimit(maxFrameBytes)
	return newWSConn(conn), true
}

func (r *relay) handleHostControl(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path != "/v1/host/control" || r.cfg.Role == "director" {
		http.NotFound(w, req)
		return
	}
	token := bearerToken(req.Header.Get("Authorization"))
	if token == "" {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	claims, err := r.verifier.Verify(token)
	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	capabilities := parseCapabilities(req.Header.Get("x-orca-host-capabilities"))
	conn, ok := upgrade(w, req)
	if !ok {
		return
	}
	go r.acceptControl(conn, claims, capabilities)
}

func (r *relay) handleHostData(w http.ResponseWriter, req *http.Request) {
	if r.cfg.Role == "director" {
		http.NotFound(w, req)
		return
	}
	connID := strings.TrimPrefix(req.URL.Path, "/v1/host/data/")
	if connID == "" || len(connID) > 128 || strings.Contains(connID, "/") {
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return
	}
	conn, ok := upgrade(w, req)
	if !ok {
		return
	}
	go r.acceptHostData(conn, connID)
}

func (r *relay) handlePhoneConnect(w http.ResponseWriter, req *http.Request) {
	hostID := strings.TrimPrefix(req.URL.Path, "/v1/connect/")
	if len(hostID) != 16 || !validHostID(hostID) {
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return
	}
	conn, ok := upgrade(w, req)
	if !ok {
		return
	}
	go r.acceptPhone(conn, hostID)
}

func validHostID(id string) bool {
	for _, c := range id {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func parseCapabilities(header string) map[string]bool {
	out := map[string]bool{}
	for _, token := range strings.Split(header, ",") {
		token = strings.TrimSpace(token)
		if token != "" && len(token) <= 64 && len(out) < 16 {
			out[token] = true
		}
	}
	return out
}

// ---- assignment lease (HS256 JWT) -------------------------------------------

func (r *relay) leaseKid() string {
	return "k1-" + fmt.Sprintf("%x", sha256Bytes([]byte(r.cfg.AssignmentSigningKey)))[:8]
}

func (r *relay) signLease(userID, hostID string, row *assignment) (string, error) {
	header := map[string]any{"alg": "HS256", "kid": r.leaseKid(), "typ": "JWT"}
	now := time.Now().Unix()
	payload := map[string]any{
		"purpose":         "cell-assignment",
		"cellId":          row.CellID,
		"cellUrl":         row.CellURL,
		"assignmentEpoch": row.Epoch,
		"relayHostId":     hostID,
		"iss":             r.cfg.PublicURL,
		"aud":             "orca-relay-cell",
		"sub":             userID,
		"iat":             now,
		"exp":             now + 300,
	}
	h, err := jsonMarshal(header)
	if err != nil {
		return "", err
	}
	p, err := jsonMarshal(payload)
	if err != nil {
		return "", err
	}
	signingInput := b64url(h) + "." + b64url(p)
	mac := hmacSHA256([]byte(r.cfg.AssignmentSigningKey), []byte(signingInput))
	return signingInput + "." + b64url(mac), nil
}

func logSession(event string, fields ...any) {
	log.Printf("%s %v", event, fields)
}
