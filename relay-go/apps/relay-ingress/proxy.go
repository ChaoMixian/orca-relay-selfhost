package main

// Stateless ingress for the relay edge: terminates TLS for one public hostname
// and re-originates every request to the edge Worker over TLS, adding the
// signed ingress header (origin the client dialled + client address).
// WebSocket upgrades become a raw byte pipe once the request head is sent, so
// frames, close codes and the edge's own refusals pass through unchanged.
//
// Logs carry counts only: never addresses, paths (they hold host ids) or
// headers (they hold tokens).

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// IngressConfig is the proxy configuration.
type IngressConfig struct {
	Name         string
	PublicOrigin string
	Upstream     *url.URL
	Secret       string
	// UpstreamCA is extra trust for the upstream certificate (local tests
	// only; production uses the system store).
	UpstreamCA []byte
	TLSKey     []byte
	TLSCert    []byte

	IdleTimeoutMs int
	// DrainDelayMs is how long health fails before the listener closes.
	// Tunnels still open DrainMs later are cut.
	DrainDelayMs int
	DrainMs      int
	Log          func(map[string]any)
}

// Inbound headers a client must never be able to set on the edge hop, and
// hop-by-hop headers.
var (
	strippedHeaderPattern = regexp.MustCompile(`(?i)^(host|x-orca-ingress.*|x-edge-.*|cf-.*|x-forwarded-.*|forwarded|x-real-ip|true-client-ip)$`)
	hopHeaderPattern      = regexp.MustCompile(`(?i)^(connection|keep-alive|proxy-connection|proxy-authorization|te|trailer|transfer-encoding|upgrade)$`)
	routedPathPattern     = regexp.MustCompile(`^/(health$|v1/)`)
	routePattern          = regexp.MustCompile(`^/v1/(host/control|connect|host/data)`)
)

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	// Node strips only an IPv4-mapped prefix (::ffff:1.2.3.4).
	if strings.HasPrefix(host, "::ffff:") && strings.Contains(host[len("::ffff:"):], ".") {
		return host[len("::ffff:"):]
	}
	return host
}

// route mirrors the regexp capture: host/control -> control, host/data -> data.
func route(rawURL string) string {
	match := routePattern.FindStringSubmatch(rawURL)
	if match == nil {
		return "other"
	}
	return strings.Replace(match[1], "host/", "", 1)
}

func isRouted(rawURL string) bool { return routedPathPattern.MatchString(rawURL) }

// Stats is a point-in-time copy of the proxy counters.
type Stats struct {
	Tunnels        int
	Opened         int
	UpstreamErrors int
	Upgrades       map[string]int
	Requests       int
}

type StatsResponse struct {
	Draining       bool           `json:"draining"`
	Tunnels        int            `json:"tunnels"`
	Opened         int            `json:"opened"`
	UpstreamErrors int            `json:"upstreamErrors"`
	Upgrades       map[string]int `json:"upgrades"`
	Requests       int            `json:"requests"`
}

type tunnel struct {
	client   net.Conn
	upstream net.Conn
	once     sync.Once
}

func (t *tunnel) destroy() {
	t.once.Do(func() {
		_ = t.client.Close()
		_ = t.upstream.Close()
	})
}

// IngressProxy is the running proxy.
type IngressProxy struct {
	config IngressConfig
	log    func(map[string]any)

	upstreamPort int
	serverName   string
	upstreamCA   *x509.CertPool
	transport    *http.Transport

	server   *http.Server
	health   *http.Server
	listener net.Listener
	lnMu     sync.Mutex

	tlsCert atomic.Pointer[tls.Certificate]

	mu      sync.Mutex
	tunnels map[*tunnel]struct{}

	connMu sync.Mutex
	conns  map[net.Conn]http.ConnState
	opened int
	upErrs int
	upg    []string
	upgN   map[string]int
	reqs   int

	draining atomic.Bool
	drained  chan struct{}
}

// NewIngressProxy builds the proxy and its health server.
func NewIngressProxy(config IngressConfig) (*IngressProxy, error) {
	if config.Log == nil {
		config.Log = defaultLog
	}
	cert, err := tls.X509KeyPair(config.TLSCert, config.TLSKey)
	if err != nil {
		return nil, err
	}
	p := &IngressProxy{
		config:       config,
		log:          config.Log,
		upstreamPort: 443,
		tunnels:      make(map[*tunnel]struct{}),
		conns:        make(map[net.Conn]http.ConnState),
		upgN:         make(map[string]int),
		drained:      make(chan struct{}),
	}
	if port := config.Upstream.Port(); port != "" {
		var parsed int
		if _, err := fmt.Sscanf(port, "%d", &parsed); err == nil {
			p.upstreamPort = parsed
		}
	}
	p.serverName = config.Upstream.Hostname()
	if ip := net.ParseIP(p.serverName); ip != nil {
		p.serverName = ""
	}
	if len(config.UpstreamCA) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(config.UpstreamCA) {
			return nil, errors.New("upstream CA is invalid")
		}
		p.upstreamCA = pool
	}
	p.tlsCert.Store(&cert)
	p.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true,
		TLSClientConfig: &tls.Config{
			RootCAs:    p.upstreamCA,
			ServerName: p.serverName,
			MinVersion: tls.VersionTLS12,
		},
	}
	p.server = &http.Server{
		Handler:           http.HandlerFunc(p.handle),
		ReadHeaderTimeout: 60 * time.Second,
		IdleTimeout:       65 * time.Second,
		TLSConfig:         p.tlsConfig(),
	}
	p.server.ConnState = p.trackConnState
	p.health = &http.Server{Handler: http.HandlerFunc(p.handleHealth)}
	return p, nil
}

func (p *IngressProxy) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert := p.tlsCert.Load()
			if cert == nil {
				return nil, errors.New("no certificate")
			}
			return cert, nil
		},
	}
}

func defaultLog(event map[string]any) {
	out := map[string]any{"at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z")}
	for k, v := range event {
		out[k] = v
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return
	}
	fmt.Println(string(encoded))
}

// ReloadTLS swaps the certificate used for new handshakes.
func (p *IngressProxy) ReloadTLS(certPEM, keyPEM []byte) error {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	p.tlsCert.Store(&cert)
	return nil
}

// ServeTLS serves HTTPS on ln until the server closes.
func (p *IngressProxy) ServeTLS(ln net.Listener) error {
	p.lnMu.Lock()
	p.listener = ln
	p.lnMu.Unlock()
	return p.server.ServeTLS(ln, "", "")
}

// ServeHealth serves the health and stats endpoints on ln.
func (p *IngressProxy) ServeHealth(ln net.Listener) error {
	return p.health.Serve(ln)
}

// Server returns the HTTPS server.
func (p *IngressProxy) Server() *http.Server { return p.server }

// Health returns the health server.
func (p *IngressProxy) Health() *http.Server { return p.health }

func (p *IngressProxy) trackConnState(conn net.Conn, state http.ConnState) {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	switch state {
	case http.StateIdle:
		p.conns[conn] = state
	case http.StateClosed, http.StateHijacked:
		delete(p.conns, conn)
	default:
		p.conns[conn] = state
	}
}

func (p *IngressProxy) closeIdleConnections() {
	p.connMu.Lock()
	idle := make([]net.Conn, 0, len(p.conns))
	for conn, state := range p.conns {
		if state == http.StateIdle {
			idle = append(idle, conn)
		}
	}
	p.connMu.Unlock()
	for _, conn := range idle {
		_ = conn.Close()
	}
}

// Drain stops the health endpoint, closes the listener, and cuts tunnels left
// after the drain window.
func (p *IngressProxy) Drain() {
	if !p.draining.CompareAndSwap(false, true) {
		return
	}
	p.log(map[string]any{"event": "drain_start", "tunnels": p.tunnelCount()})
	time.Sleep(time.Duration(p.config.DrainDelayMs) * time.Millisecond)
	p.lnMu.Lock()
	if p.listener != nil {
		_ = p.listener.Close()
	}
	p.lnMu.Unlock()
	p.closeIdleConnections()
	deadline := time.Now().Add(time.Duration(p.config.DrainMs) * time.Millisecond)
	for p.tunnelCount() > 0 && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	p.mu.Lock()
	cut := len(p.tunnels)
	open := make([]*tunnel, 0, len(p.tunnels))
	for t := range p.tunnels {
		open = append(open, t)
	}
	p.mu.Unlock()
	for _, t := range open {
		t.destroy()
	}
	_ = p.server.Close()
	p.health.Close()
	p.transport.CloseIdleConnections()
	p.log(map[string]any{"event": "drain_done", "cut": cut})
	close(p.drained)
}

func (p *IngressProxy) tunnelCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.tunnels)
}

// Stats returns a copy of the counters.
func (p *IngressProxy) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	upgrades := make(map[string]int, len(p.upgN))
	for k, v := range p.upgN {
		upgrades[k] = v
	}
	return Stats{
		Tunnels:        len(p.tunnels),
		Opened:         p.opened,
		UpstreamErrors: p.upErrs,
		Upgrades:       upgrades,
		Requests:       p.reqs,
	}
}

func (p *IngressProxy) statsResponse() StatsResponse {
	stats := p.Stats()
	return StatsResponse{
		Draining:       p.draining.Load(),
		Tunnels:        stats.Tunnels,
		Opened:         stats.Opened,
		UpstreamErrors: stats.UpstreamErrors,
		Upgrades:       stats.Upgrades,
		Requests:       stats.Requests,
	}
}

func (p *IngressProxy) recordUpgrade(status string) {
	p.mu.Lock()
	p.upgN[status]++
	p.upg = append(p.upg, status)
	p.mu.Unlock()
}

func (p *IngressProxy) addTunnel(t *tunnel) {
	p.mu.Lock()
	p.tunnels[t] = struct{}{}
	p.opened++
	p.mu.Unlock()
}

func (p *IngressProxy) removeTunnel(t *tunnel) {
	p.mu.Lock()
	delete(p.tunnels, t)
	p.mu.Unlock()
}

func (p *IngressProxy) outboundHeaders(r *http.Request, keepHop bool) http.Header {
	headers := make(http.Header, len(r.Header)+2)
	for name, values := range r.Header {
		if strippedHeaderPattern.MatchString(name) || (!keepHop && hopHeaderPattern.MatchString(name)) {
			continue
		}
		headers[name] = append([]string(nil), values...)
	}
	if _, ok := r.Header["User-Agent"]; ok {
		if _, forwarded := headers["User-Agent"]; !forwarded {
			headers["User-Agent"] = []string{}
		}
	} else {
		// net/http would add Go-http-client/1.1; the Node proxy forwards none.
		headers["User-Agent"] = []string{}
	}
	headers.Set("Host", p.config.Upstream.Host)
	headers.Set(relaycontract.INGRESS_HEADER, relaycontract.SignIngressHeader(p.config.Secret, relaycontract.IngressClaim{
		Name:     p.config.Name,
		Origin:   p.config.PublicOrigin,
		ClientIP: clientIP(r.RemoteAddr),
	}, time.Now().UnixMilli()))
	return headers
}

func (p *IngressProxy) handle(w http.ResponseWriter, r *http.Request) {
	if isUpgradeRequest(r) {
		p.handleUpgrade(w, r)
		return
	}
	p.handleRequest(w, r)
}

func isUpgradeRequest(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "") && r.Header.Get("Upgrade") != "" {
		for _, token := range strings.Split(r.Header.Get("Connection"), ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

func (p *IngressProxy) handleRequest(w http.ResponseWriter, r *http.Request) {
	rawURL := r.URL.RequestURI()
	if !isRouted(rawURL) {
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusNotFound)
		return
	}
	p.mu.Lock()
	p.reqs++
	p.mu.Unlock()

	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Scheme = "https"
	out.URL.Host = p.config.Upstream.Host
	out.Host = p.config.Upstream.Host
	out.Header = p.outboundHeaders(r, false)
	out.Body = r.Body
	out.Close = false

	response, err := p.transport.RoundTrip(out)
	if err != nil {
		p.mu.Lock()
		p.upErrs++
		p.mu.Unlock()
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	headers := w.Header()
	for name, values := range response.Header {
		if hopHeaderPattern.MatchString(name) {
			continue
		}
		headers[name] = values
	}
	w.WriteHeader(response.StatusCode)
	flushStream(w, response.Body)
}

func flushStream(w http.ResponseWriter, body io.Reader) {
	flusher, _ := w.(http.Flusher)
	buffer := make([]byte, 32*1024)
	for {
		n, err := body.Read(buffer)
		if n > 0 {
			if _, writeErr := w.Write(buffer[:n]); writeErr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func (p *IngressProxy) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/stats" {
		w.Header().Set("Content-Type", "application/json")
		encoded, _ := json.Marshal(p.statsResponse())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(encoded)
		return
	}
	w.Header().Set("Content-Length", "0")
	if p.draining.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (p *IngressProxy) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	rawURL := r.URL.RequestURI()
	if p.draining.Load() || !isRouted(rawURL) {
		status := http.StatusNotFound
		if p.draining.Load() {
			status = http.StatusServiceUnavailable
		}
		w.Header().Set("Connection", "close")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(status)
		return
	}
	kind := route(rawURL)
	headers := p.outboundHeaders(r, true)

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return
	}
	clientConn, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	client := &bufferedConn{Conn: clientConn, reader: rw.Reader}

	dialer := &net.Dialer{KeepAlive: 30 * time.Second}
	upstreamRaw, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(p.config.Upstream.Hostname(), fmt.Sprint(p.upstreamPort)), &tls.Config{
		RootCAs:    p.upstreamCA,
		ServerName: p.serverName,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		p.mu.Lock()
		p.opened++
		p.upErrs++
		p.mu.Unlock()
		_, _ = writeAll(client, []byte("HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"))
		_ = client.Close()
		return
	}
	setTCPOptions(upstreamRaw, 30*time.Second)
	setTCPOptions(clientConn, 30*time.Second)
	upstream := net.Conn(upstreamRaw)
	activity := newTunnelActivity(time.Duration(p.config.IdleTimeoutMs)*time.Millisecond, client, upstream)
	activity.touch()

	t := &tunnel{client: client, upstream: upstream}
	p.addTunnel(t)

	var head bytes.Buffer
	head.WriteString(r.Method)
	head.WriteString(" ")
	head.WriteString(rawURL)
	head.WriteString(" HTTP/1.1\r\n")
	for name, values := range headers {
		for _, value := range values {
			head.WriteString(name)
			head.WriteString(": ")
			head.WriteString(value)
			head.WriteString("\r\n")
		}
	}
	head.WriteString("\r\n")
	if _, err := upstream.Write(head.Bytes()); err != nil {
		t.destroy()
		p.removeTunnel(t)
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		p.pipeClientToUpstream(t, activity)
	}()
	go func() {
		defer wg.Done()
		p.pipeUpstreamToClient(t, kind, activity)
	}()
	go func() {
		wg.Wait()
		p.removeTunnel(t)
	}()
}

func (p *IngressProxy) pipeClientToUpstream(t *tunnel, activity *tunnelActivity) {
	buffer := make([]byte, 32*1024)
	for {
		n, err := t.client.Read(buffer)
		if n > 0 {
			activity.touch()
			if _, writeErr := writeAll(t.upstream, buffer[:n]); writeErr != nil {
				t.destroy()
				return
			}
			activity.touch()
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				halfCloseWrite(t.upstream)
				time.AfterFunc(5*time.Second, func() { _ = t.upstream.Close() })
			} else {
				t.destroy()
			}
			return
		}
	}
}

func (p *IngressProxy) pipeUpstreamToClient(t *tunnel, kind string, activity *tunnelActivity) {
	buffer := make([]byte, 32*1024)
	first := true
	for {
		n, err := t.upstream.Read(buffer)
		if n > 0 {
			activity.touch()
			if first {
				first = false
				if n >= 12 {
					p.recordUpgrade(kind + ":" + string(buffer[9:12]))
				}
			}
			if _, writeErr := writeAll(t.client, buffer[:n]); writeErr != nil {
				t.destroy()
				return
			}
			activity.touch()
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				halfCloseWrite(t.client)
				time.AfterFunc(5*time.Second, func() { _ = t.client.Close() })
			} else {
				t.destroy()
			}
			return
		}
	}
}

func writeAll(w io.Writer, data []byte) (int, error) {
	written := 0
	for len(data) > 0 {
		n, err := w.Write(data)
		written += n
		data = data[n:]
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

type closeWriter interface{ CloseWrite() error }

func halfCloseWrite(conn net.Conn) {
	if cw, ok := conn.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = conn.Close()
}

func setTCPOptions(conn net.Conn, keepAlive time.Duration) {
	unwrapped := conn
	if tlsConn, ok := conn.(*tls.Conn); ok {
		unwrapped = tlsConn.NetConn()
	}
	if tcp, ok := unwrapped.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(keepAlive)
		_ = tcp.SetNoDelay(true)
	}
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// tunnelActivity mirrors socket.setTimeout: a tunnel is idle only when neither
// direction has moved bytes. Activity in either pipe refreshes the deadline on
// both connections, so a one-way stream is never cut.
type tunnelActivity struct {
	timeout time.Duration
	conns   []net.Conn
	mu      sync.Mutex
}

func newTunnelActivity(timeout time.Duration, conns ...net.Conn) *tunnelActivity {
	return &tunnelActivity{timeout: timeout, conns: conns}
}

func (a *tunnelActivity) touch() {
	if a.timeout <= 0 {
		return
	}
	deadline := time.Now().Add(a.timeout)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, conn := range a.conns {
		_ = conn.SetDeadline(deadline)
	}
}
