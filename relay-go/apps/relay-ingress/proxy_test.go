package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const testSecret = "ssssssssssssssssssssssssssssssssssssssss"
const testOrigin = "https://cn.relay.example"

type testState struct {
	mu       sync.Mutex
	headers  []http.Header
	closes   []int
	events   []map[string]any
	eventMu  sync.Mutex
	closeSig chan int
}

func (s *testState) recordHeaders(header http.Header) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.headers = append(s.headers, header.Clone())
}

func (s *testState) recordClose(code int) {
	s.mu.Lock()
	s.closes = append(s.closes, code)
	s.mu.Unlock()
	select {
	case s.closeSig <- code:
	default:
	}
}

func (s *testState) lastHeaders() http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.headers) == 0 {
		return nil
	}
	return s.headers[len(s.headers)-1]
}

func (s *testState) headerCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.headers)
}

func (s *testState) lastClose() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.closes) == 0 {
		return 0
	}
	return s.closes[len(s.closes)-1]
}

func (s *testState) log(event map[string]any) {
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	s.events = append(s.events, event)
}

func (s *testState) logged() []map[string]any {
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	out := make([]map[string]any, len(s.events))
	copy(out, s.events)
	return out
}

func makeTLSCertificate(t *testing.T) ([]byte, []byte, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to build test pool")
	}
	return certPEM, keyPEM, pool
}

func newUpstream(t *testing.T, state *testState, cert tls.Certificate) (string, func()) {
	t.Helper()
	upgrader := websocket.Upgrader{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorded := r.Header.Clone()
		recorded.Set("Host", r.Host)
		state.recordHeaders(recorded)
		if r.Header.Get("Upgrade") != "" {
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			for {
				messageType, data, err := conn.ReadMessage()
				if err != nil {
					var closeErr *websocket.CloseError
					if ok := errorsAs(err, &closeErr); ok {
						state.recordClose(closeErr.Code)
					}
					return
				}
				if string(data) == "close-me" {
					_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(4409, "host not on this cell"))
					return
				}
				if string(data) == "quiet" {
					// Deliberately no reply: exercises a one-way tunnel.
					continue
				}
				if err := conn.WriteMessage(messageType, data); err != nil {
					return
				}
			}
		}
		_, _ = w.Write([]byte("edge says hi"))
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	tlsListener := tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	go func() { _ = server.Serve(tlsListener) }()
	return listener.Addr().String(), func() {
		_ = server.Close()
		_ = listener.Close()
	}
}

func errorsAs(err error, target any) bool {
	switch typed := target.(type) {
	case **websocket.CloseError:
		value, ok := err.(*websocket.CloseError)
		if ok {
			*typed = value
		}
		return ok
	}
	return false
}

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func TestIngressProxy(t *testing.T) {
	certPEM, keyPEM, pool := makeTLSCertificate(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	state := &testState{closeSig: make(chan int, 16)}
	upstreamAddr, closeUpstream := newUpstream(t, state, cert)
	defer closeUpstream()
	upstreamURL, err := url.Parse("https://" + upstreamAddr)
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := NewIngressProxy(IngressConfig{
		Name:          "cn",
		PublicOrigin:  testOrigin,
		Upstream:      upstreamURL,
		UpstreamCA:    certPEM,
		Secret:        testSecret,
		TLSKey:        keyPEM,
		TLSCert:       certPEM,
		IdleTimeoutMs: 300_000,
		DrainDelayMs:  50,
		DrainMs:       400,
		Log:           state.log,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxyListener := listenLoopback(t)
	go func() { _ = proxy.ServeTLS(proxyListener) }()
	defer proxy.Server().Close()
	base := "https://" + proxyListener.Addr().String()

	healthListener := listenLoopback(t)
	go func() { _ = proxy.ServeHealth(healthListener) }()
	healthURL := "http://" + healthListener.Addr().String() + "/healthz"

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	defer client.CloseIdleConnections()
	call := func(method, path string, headers map[string]string) (int, string) {
		request, err := http.NewRequest(method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("call %s %s: %v", method, path, err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return response.StatusCode, string(body)
	}
	openWS := func(path string, headers map[string]string) (*websocket.Conn, *http.Response, error) {
		dialer := websocket.Dialer{
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			EnableCompression: false,
		}
		requestHeaders := http.Header{}
		for name, value := range headers {
			requestHeaders.Set(name, value)
		}
		return dialer.Dial("wss"+strings.TrimPrefix(base, "https")+path, requestHeaders)
	}

	t.Run("forwards plain requests with a signed header and strips anything a client could forge", func(t *testing.T) {
		forged := map[string]string{
			relaycontract.INGRESS_HEADER: "v1 cn https://evil.example 1.2.3.4 0 x",
			"cf-connecting-ip":           "1.2.3.4",
			"x-forwarded-for":            "1.2.3.4",
			"x-edge-origin":              "https://evil.example",
		}
		status, body := call("GET", "/health", forged)
		if status != 200 || body != "edge says hi" {
			t.Fatalf("got %d %q", status, body)
		}
		headers := state.lastHeaders()
		if headers == nil {
			t.Fatal("upstream saw no request")
		}
		if !regexp.MustCompile(`^127\.0\.0\.1:\d+$`).MatchString(headers.Get("Host")) {
			t.Fatalf("host = %q", headers.Get("Host"))
		}
		for _, name := range []string{"Cf-Connecting-Ip", "X-Forwarded-For", "X-Edge-Origin"} {
			if headers.Get(name) != "" {
				t.Fatalf("%s leaked: %q", name, headers.Get(name))
			}
		}
		claim := relaycontract.VerifyIngressHeader(headers.Get(relaycontract.INGRESS_HEADER), []string{testSecret}, time.Now().UnixMilli())
		if claim == nil {
			t.Fatal("signed ingress header did not verify")
		}
		if claim.Name != "cn" || claim.Origin != testOrigin || claim.ClientIP != "127.0.0.1" {
			t.Fatalf("claim = %+v", claim)
		}
	})

	t.Run("answers 404 itself for anything outside /v1 and /health", func(t *testing.T) {
		before := state.headerCount()
		status, _ := call("POST", "/__admin/assign", nil)
		conn, response, err := openWS("/__spike/abort/x", map[string]string{"Authorization": "Bearer t"})
		if err == nil {
			conn.Close()
			t.Fatal("expected refusal")
		}
		if response == nil || response.StatusCode != 404 {
			t.Fatalf("upgrade response = %v", response)
		}
		if status != 404 {
			t.Fatalf("status = %d", status)
		}
		if state.headerCount() != before {
			t.Fatal("refused request reached the edge")
		}
	})

	t.Run("pipes WebSocket frames and close codes both ways, unchanged", func(t *testing.T) {
		conn, _, err := openWS("/v1/host/control", map[string]string{"Authorization": "Bearer token-value"})
		if err != nil {
			t.Fatal(err)
		}
		if got := state.lastHeaders().Get("Authorization"); got != "Bearer token-value" {
			t.Fatalf("authorization = %q", got)
		}
		big := make([]byte, 4*1024*1024)
		for i := range big {
			big[i] = 7
		}
		if err := conn.WriteMessage(websocket.BinaryMessage, big); err != nil {
			t.Fatal(err)
		}
		messageType, echoed, err := conn.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if messageType != websocket.BinaryMessage || len(echoed) != len(big) {
			t.Fatalf("echo type=%d len=%d", messageType, len(echoed))
		}
		for i := range big {
			if echoed[i] != big[i] {
				t.Fatal("echo differs")
			}
		}
		if err := conn.WriteMessage(websocket.TextMessage, []byte("close-me")); err != nil {
			t.Fatal(err)
		}
		_, _, err = conn.ReadMessage()
		var closeErr *websocket.CloseError
		if !errorsAs(err, &closeErr) || closeErr.Code != 4409 || closeErr.Text != "host not on this cell" {
			t.Fatalf("close = %v", err)
		}
		conn.Close()

		mine, _, err := openWS("/v1/connect/AbCdEfGhIjKlMnOp", map[string]string{"Authorization": "Bearer x"})
		if err != nil {
			t.Fatal(err)
		}
		if err := mine.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(4001, "bye")); err != nil {
			t.Fatal(err)
		}
		deadline := time.After(2 * time.Second)
		for {
			if state.lastClose() == 4001 {
				break
			}
			select {
			case <-state.closeSig:
			case <-deadline:
				t.Fatalf("upstream close code = %d", state.lastClose())
			}
		}
		mine.Close()
	})

	t.Run("keeps a one-way tunnel alive while either direction is active", func(t *testing.T) {
		oneWay, err := NewIngressProxy(IngressConfig{
			Name:          "cn",
			PublicOrigin:  testOrigin,
			Upstream:      upstreamURL,
			UpstreamCA:    certPEM,
			Secret:        testSecret,
			TLSKey:        keyPEM,
			TLSCert:       certPEM,
			IdleTimeoutMs: 400,
			DrainDelayMs:  10,
			DrainMs:       100,
			Log:           state.log,
		})
		if err != nil {
			t.Fatal(err)
		}
		listener := listenLoopback(t)
		go func() { _ = oneWay.ServeTLS(listener) }()
		defer oneWay.Server().Close()
		dialer := websocket.Dialer{
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			EnableCompression: false,
		}
		headers := http.Header{"Authorization": []string{"Bearer one-way"}}
		conn, _, err := dialer.Dial("wss://"+listener.Addr().String()+"/v1/host/control", headers)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		// Only the client writes; the edge never replies. Three idle windows
		// must not cut the tunnel.
		for range 12 {
			if err := conn.WriteMessage(websocket.TextMessage, []byte("quiet")); err != nil {
				t.Fatalf("tunnel cut after one-way traffic: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err := conn.WriteMessage(websocket.TextMessage, []byte("alive")); err != nil {
			t.Fatalf("write after one-way traffic: %v", err)
		}
		_, echoed, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read after one-way traffic: %v", err)
		}
		if string(echoed) != "alive" {
			t.Fatalf("echo = %q", echoed)
		}
	})

	t.Run("passes the edge's refusal of an upgrade through as-is", func(t *testing.T) {
		conn, response, err := openWS("/v1/host/control", nil)
		if err == nil {
			conn.Close()
			t.Fatal("expected refusal")
		}
		if response == nil || response.StatusCode != 401 {
			t.Fatalf("response = %v", response)
		}
	})

	t.Run("drains: health fails, open tunnels are cut after the drain window, logs carry no address, path or token", func(t *testing.T) {
		conn, _, err := openWS("/v1/host/control", map[string]string{"Authorization": "Bearer secret-token"})
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.Get(healthURL)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 200 {
			t.Fatalf("health = %d", response.StatusCode)
		}
		started := time.Now()
		drained := make(chan struct{})
		go func() {
			proxy.Drain()
			close(drained)
		}()
		response, err = http.Get(healthURL)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 503 {
			t.Fatalf("health during drain = %d", response.StatusCode)
		}
		_, _, err = conn.ReadMessage()
		var closeErr *websocket.CloseError
		if !errorsAs(err, &closeErr) || closeErr.Code != 1006 {
			t.Fatalf("tunnel close = %v", err)
		}
		<-drained
		if elapsed := time.Since(started); elapsed < 400*time.Millisecond {
			t.Fatalf("drain took %v", elapsed)
		}
		var eventNames []string
		for _, event := range state.logged() {
			eventNames = append(eventNames, event["event"].(string))
		}
		if strings.Join(eventNames, ",") != "drain_start,drain_done" {
			t.Fatalf("events = %v", eventNames)
		}
		last := state.logged()[len(state.logged())-1]
		if last["cut"] != 1 {
			t.Fatalf("cut = %v", last["cut"])
		}
		stats := proxy.Stats()
		if stats.Upgrades["control:101"] != 2 || stats.Upgrades["control:401"] != 1 || stats.Upgrades["connect:101"] != 1 {
			t.Fatalf("upgrades = %v", stats.Upgrades)
		}
		encoded, _ := json.Marshal(struct {
			Events []map[string]any `json:"events"`
			Stats  Stats            `json:"stats"`
		}{state.logged(), stats})
		for _, leak := range []string{"127.0.0.1", "/v1/", "Bearer", testSecret, "secret-token"} {
			if strings.Contains(string(encoded), leak) {
				t.Fatalf("logs leak %q: %s", leak, encoded)
			}
		}
	})
}
