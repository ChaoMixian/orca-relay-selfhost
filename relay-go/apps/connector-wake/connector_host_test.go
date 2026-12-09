package main

// Regression tests for the host actor's socket bounds: an oversized inbound
// frame is rejected before it is buffered in full (see the frame-too-big
// protocol test), and a wake to a peer that never reads is bounded and does not
// hold the host's state lock.

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type hijackWriter struct {
	conn   net.Conn
	header http.Header
	status int
}

func (writer *hijackWriter) Header() http.Header {
	if writer.header == nil {
		writer.header = http.Header{}
	}
	return writer.header
}
func (writer *hijackWriter) Write(data []byte) (int, error) { return len(data), nil }
func (writer *hijackWriter) WriteHeader(status int)         { writer.status = status }
func (writer *hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return writer.conn, bufio.NewReadWriter(bufio.NewReader(writer.conn), bufio.NewWriter(writer.conn)), nil
}

// silentPeerSocket returns a server-side websocket whose peer never reads:
// net.Pipe has no buffer, so the next frame write blocks until its deadline.
func silentPeerSocket(t *testing.T) *websocket.Conn {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		_ = serverConn.Close()
		_ = clientConn.Close()
	})
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://host.test/v1/connector/wake", nil)
	request.Header.Set("upgrade", "websocket")
	request.Header.Set("connection", "Upgrade")
	request.Header.Set("sec-websocket-version", "13")
	request.Header.Set("sec-websocket-key", base64.StdEncoding.EncodeToString(key))

	writer := &hijackWriter{conn: serverConn}
	upgraded := make(chan *websocket.Conn, 1)
	upgradeErr := make(chan error, 1)
	go func() {
		conn, err := upgrader.Upgrade(writer, request, nil)
		if err != nil {
			upgradeErr <- err
			return
		}
		upgraded <- conn
	}()
	// Drain only the 101 response; after this the peer never reads again.
	if _, err := http.ReadResponse(bufio.NewReader(clientConn), request); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-upgradeErr:
		t.Fatal(err)
	case conn := <-upgraded:
		return conn
	case <-time.After(3 * time.Second):
		t.Fatal("upgrade over pipe timed out")
	}
	return nil
}

func TestBackpressuredWakeIsBounded(t *testing.T) {
	conn := silentPeerSocket(t)
	const writeTimeout = 100 * time.Millisecond
	env := &Env{WriteTimeout: writeTimeout}
	host := &ConnectorHost{env: env, sockets: map[*hostSocket]struct{}{}}
	socket := &hostSocket{conn: conn, place: "local"}
	host.sockets[socket] = struct{}{}

	started := time.Now()
	resultCh := make(chan WakeResult, 1)
	go func() { resultCh <- host.Wake("") }()

	// The write is in flight and blocked. The old code held host.mu across it.
	time.Sleep(writeTimeout / 2)
	if !host.mu.TryLock() {
		t.Fatal("host state lock held across the network write")
	}
	host.mu.Unlock()

	select {
	case result := <-resultCh:
		if result != WakeError {
			t.Fatalf("wake result = %q", result)
		}
		elapsed := time.Since(started)
		if elapsed < writeTimeout/2 {
			t.Fatalf("wake gave up before its deadline: %s", elapsed)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("backpressured wake took %s", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("wake did not return")
	}
	if next := host.Wake(""); next != WakeNoSocket {
		t.Fatalf("after the failed send: %q", next)
	}
}
