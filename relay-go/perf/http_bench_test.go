package perf

// HTTP handler benchmarks for /health and the /v1/connect rejection path.
// The handlers are copied from apps/relay/internal/relayapp/app.go:382-392 and
// server.go:697-747. relayapp is internal, so the copy is unavoidable.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

var relayHostIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16}$`)

// benchWriteJSON mirrors relayapp.writeJSON (app.go:481-490).
func benchWriteJSON(writer http.ResponseWriter, status int, body any) {
	encoded, err := json.Marshal(body)
	if err != nil {
		http.Error(writer, "internal server error", http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(encoded)
}

// benchHealth mirrors App.health (app.go:382-392).
func benchHealth(role string) http.HandlerFunc {
	return func(writer http.ResponseWriter, _ *http.Request) {
		body := map[string]any{
			"ok":                         true,
			"connectionCapacityProtocol": 2,
			"drainPaceWindowMaxMs":       5000,
		}
		if role != "cell" {
			body["capacityReportedCapMin"] = true
		}
		benchWriteJSON(writer, http.StatusOK, body)
	}
}

// benchRejectUpgrade mirrors rejectUpgrade (server.go:719-747).
func benchRejectUpgrade(writer http.ResponseWriter, request *http.Request, status int, message string, retryAfter *int64) {
	hijacker, ok := writer.(http.Hijacker)
	if !ok {
		writer.WriteHeader(status)
		return
	}
	connection, buffer, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer connection.Close()
	extra := ""
	if retryAfter != nil {
		extra = fmt.Sprintf("Retry-After: %d\r\n", *retryAfter)
	}
	_, _ = buffer.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\r\n%sConnection: close\r\nContent-Length: 0\r\n\r\n",
		status, message, extra))
	_ = buffer.Flush()
}

// benchConnectReject mirrors the /v1/connect checks that run before any
// websocket framing (server.go:748-770): path pattern, then ledger/admission
// refusal.
func benchConnectReject(writer http.ResponseWriter, request *http.Request) {
	hostID := strings.TrimPrefix(request.URL.Path, "/v1/connect/")
	if !relayHostIDPattern.MatchString(hostID) {
		benchRejectUpgrade(writer, request, http.StatusTooManyRequests, "Too Many Requests", nil)
		return
	}
	retry := int64(5)
	benchRejectUpgrade(writer, request, http.StatusServiceUnavailable, "Service Unavailable", &retry)
}

func BenchmarkHTTPHealth(b *testing.B) {
	for _, role := range []string{"cell", "director"} {
		b.Run(role, func(b *testing.B) {
			handler := benchHealth(role)
			request := httptest.NewRequest(http.MethodGet, "/health", nil)
			recorder := httptest.NewRecorder()
			b.ReportAllocs()
			for range b.N {
				recorder.Body.Reset()
				handler(recorder, request)
				if recorder.Code != http.StatusOK {
					b.Fatalf("status %d", recorder.Code)
				}
			}
		})
	}
}

func BenchmarkHTTPHealthRoundTrip(b *testing.B) {
	server := httptest.NewServer(benchHealth("cell"))
	defer server.Close()
	client := server.Client()
	client.Transport.(*http.Transport).MaxIdleConnsPerHost = 64
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		response, err := client.Get(server.URL + "/health")
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			b.Fatalf("status %d", response.StatusCode)
		}
	}
	b.StopTimer()
}

func BenchmarkHTTPConnectReject(b *testing.B) {
	cases := []struct {
		name string
		path string
	}{
		{"invalid-host", "/v1/connect/not-a-valid-host"},
		{"capacity", "/v1/connect/abcdefghijklmnop"},
	}
	for _, testCase := range cases {
		b.Run(testCase.name, func(b *testing.B) {
			request := httptest.NewRequest(http.MethodGet, testCase.path, nil)
			request.Header.Set("Connection", "Upgrade")
			request.Header.Set("Upgrade", "websocket")
			b.ReportAllocs()
			for range b.N {
				writer := &hijackDiscardWriter{header: make(http.Header)}
				benchConnectReject(writer, request)
			}
		})
	}
}

// hijackDiscardWriter accepts a hijack but discards the response bytes, so the
// benchmark measures handler formatting and hijack setup without a loopback
// connection.
type hijackDiscardWriter struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (w *hijackDiscardWriter) Header() http.Header { return w.header }

func (w *hijackDiscardWriter) Write(data []byte) (int, error) { return w.body.Write(data) }

func (w *hijackDiscardWriter) WriteHeader(status int) { w.code = status }

func (w *hijackDiscardWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn := discardNetConn{}
	return conn, bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn)), nil
}

type discardNetConn struct{}

func (discardNetConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (discardNetConn) Write(data []byte) (int, error)   { return len(data), nil }
func (discardNetConn) Close() error                     { return nil }
func (discardNetConn) LocalAddr() net.Addr              { return discardAddr{} }
func (discardNetConn) RemoteAddr() net.Addr             { return discardAddr{} }
func (discardNetConn) SetDeadline(time.Time) error      { return nil }
func (discardNetConn) SetReadDeadline(time.Time) error  { return nil }
func (discardNetConn) SetWriteDeadline(time.Time) error { return nil }

type discardAddr struct{}

func (discardAddr) Network() string { return "discard" }
func (discardAddr) String() string  { return "discard" }
