package streamreauth

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func newTestHandler(t *testing.T, authURL string, interval time.Duration) *Handler {
	t.Helper()
	h := &Handler{
		URI:      authURL,
		Interval: caddy.Duration(interval),
		Timeout:  caddy.Duration(interval / 2),
	}
	h.setup()
	t.Cleanup(func() { _ = h.Cleanup() })
	return h
}

func upgradeRequest() *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/chat?room=7", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.RemoteAddr = "203.0.113.9:5678"
	return req
}

// pipeWriter is a hijackable ResponseWriter backed by one end of a net.Pipe.
type pipeWriter struct {
	header http.Header
	conn   net.Conn
}

func (w *pipeWriter) Header() http.Header         { return w.header }
func (w *pipeWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *pipeWriter) WriteHeader(int)             {}

func (w *pipeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

// startStream runs the handler with a next handler that hijacks, and returns
// the other end of the connection plus a function that closes the proxy side.
func startStream(t *testing.T, h *Handler, req *http.Request) (client net.Conn, proxyClose func()) {
	t.Helper()
	proxySide, clientSide := net.Pipe()
	rw := &pipeWriter{header: make(http.Header), conn: proxySide}
	var hijacked net.Conn
	err := h.ServeHTTP(rw, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return err
		}
		hijacked = conn
		return nil
	}))
	if err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	if hijacked == nil {
		t.Fatal("next handler did not hijack")
	}
	t.Cleanup(func() {
		clientSide.Close()
		hijacked.Close()
	})
	return clientSide, func() { hijacked.Close() }
}

func assertOpen(t *testing.T, conn net.Conn, wait time.Duration) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("unexpected data on stream")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("connection closed, want open: %v", err)
	}
}

func assertClosed(t *testing.T, conn net.Conn, wait time.Duration) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("unexpected data on stream")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("connection still open after %s", wait)
	}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met before timeout")
}

// Test 1: a 3xx decision closes a really hijacked connection.
func TestRevokeClosesHijackedConn(t *testing.T) {
	var mu sync.Mutex
	revoked := false
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if revoked {
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer auth.Close()

	h := newTestHandler(t, auth.URL, 50*time.Millisecond)

	connCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return err
			}
			connCh <- conn
			return nil
		}))
		if err != nil {
			errCh <- err
		}
	}))
	defer proxy.Close()

	client, err := net.Dial("tcp", proxy.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := fmt.Fprintf(client, "GET /chat HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
		t.Fatal(err)
	}

	var serverConn net.Conn
	select {
	case serverConn = <-connCh:
	case err := <-errCh:
		t.Fatalf("proxy handler: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for hijack")
	}
	defer serverConn.Close()

	mu.Lock()
	revoked = true
	mu.Unlock()

	assertClosed(t, client, 500*time.Millisecond)
}

// An HTTP/2 extended-CONNECT WebSocket is not hijacked; revocation must end
// it by closing the request body that reverse_proxy reads the client from.
func TestRevokeClosesExtendedConnectStream(t *testing.T) {
	var revoked atomic.Bool
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if revoked.Load() {
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer auth.Close()

	h := newTestHandler(t, auth.URL, 50*time.Millisecond)

	clientSide, proxySide := net.Pipe()
	defer clientSide.Close()
	req := httptest.NewRequest(http.MethodConnect, "/socket.io/", proxySide)
	req.ProtoMajor = 2
	req.Header.Set(":protocol", "websocket")

	served := make(chan error, 1)
	go func() {
		served <- h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			// Stand-in for reverse_proxy's client-to-backend copy.
			_, err := r.Body.Read(make([]byte, 1))
			return err
		}))
	}()

	select {
	case <-served:
		t.Fatal("stream ended before revocation")
	case <-time.After(200 * time.Millisecond):
	}
	revoked.Store(true)
	select {
	case <-served:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("stream still open after revocation")
	}
}

// Test 2: server errors and transport failures keep the stream open.
func TestServerErrorAndUnreachableKeepConnOpen(t *testing.T) {
	t.Run("5xx", func(t *testing.T) {
		auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer auth.Close()

		h := newTestHandler(t, auth.URL, 30*time.Millisecond)
		client, _ := startStream(t, h, upgradeRequest())
		time.Sleep(150 * time.Millisecond)
		assertOpen(t, client, 100*time.Millisecond)
	})

	t.Run("unreachable", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()

		h := newTestHandler(t, "http://"+addr+"/auth", 30*time.Millisecond)
		client, _ := startStream(t, h, upgradeRequest())
		time.Sleep(150 * time.Millisecond)
		assertOpen(t, client, 100*time.Millisecond)
	})
}

// Test 3: copied request headers and forwarding headers reach the endpoint.
func TestCheckForwardsHeaders(t *testing.T) {
	seen := make(chan http.Header, 1)
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case seen <- r.Header.Clone():
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer auth.Close()

	h := newTestHandler(t, auth.URL, 20*time.Millisecond)
	req := upgradeRequest()
	req.Header.Set("Cookie", "session=abc123")
	req.Host = "app.example.test"

	_, _ = startStream(t, h, req)

	var got http.Header
	select {
	case got = <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("auth endpoint was not called")
	}

	checks := map[string]string{
		"Cookie":             "session=abc123",
		"Authorization":      "",
		"X-Forwarded-Method": http.MethodGet,
		"X-Forwarded-Uri":    "/chat?room=7",
		"X-Forwarded-Host":   "app.example.test",
		"X-Forwarded-Proto":  "http",
		"X-Forwarded-For":    "203.0.113.9",
	}
	for name, want := range checks {
		if got := got.Get(name); got != want {
			t.Errorf("header %s = %q, want %q", name, got, want)
		}
	}
}

// Test 4: non-upgrade requests keep the original ResponseWriter.
func TestNonUpgradeUsesOriginalWriter(t *testing.T) {
	h := &Handler{URI: "http://127.0.0.1:1/auth"}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/plain", nil)
	var got http.ResponseWriter
	err := h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		got = w
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got != http.ResponseWriter(rec) {
		t.Fatalf("next received %T, want the original writer", got)
	}
}

// Test 5: closing the connection from the proxy side stops the checks.
func TestProxyCloseStopsChecks(t *testing.T) {
	var count atomic.Int64
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer auth.Close()

	h := newTestHandler(t, auth.URL, 25*time.Millisecond)
	_, closeProxy := startStream(t, h, upgradeRequest())

	waitFor(t, 2*time.Second, func() bool { return count.Load() >= 2 })
	closeProxy()
	time.Sleep(150 * time.Millisecond)
	before := count.Load()
	time.Sleep(150 * time.Millisecond)
	if after := count.Load(); after != before {
		t.Fatalf("checks continued after proxy close: %d -> %d", before, after)
	}
}

// Test 6: Cleanup stops checks but does not close the connection.
func TestCleanupStopsChecksWithoutClosingConn(t *testing.T) {
	var count atomic.Int64
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer auth.Close()

	h := newTestHandler(t, auth.URL, 25*time.Millisecond)
	client, _ := startStream(t, h, upgradeRequest())

	waitFor(t, 2*time.Second, func() bool { return count.Load() >= 2 })
	if err := h.Cleanup(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	before := count.Load()
	time.Sleep(150 * time.Millisecond)
	if after := count.Load(); after != before {
		t.Fatalf("checks continued after Cleanup: %d -> %d", before, after)
	}
	assertOpen(t, client, 100*time.Millisecond)
}

// Test 7: validation rejects unusable configurations.
func TestValidate(t *testing.T) {
	valid := func() Handler {
		return Handler{
			URI:      "http://127.0.0.1:8032/_circle/auth",
			Interval: caddy.Duration(15 * time.Second),
			Timeout:  caddy.Duration(5 * time.Second),
		}
	}

	tests := []struct {
		name    string
		mutate  func(*Handler)
		wantErr bool
	}{
		{"valid", func(*Handler) {}, false},
		{"valid defaults", func(h *Handler) { h.Interval = 0; h.Timeout = 0 }, false},
		{"https", func(h *Handler) { h.URI = "https://auth.example.test/check" }, false},
		{"relative uri", func(h *Handler) { h.URI = "/_circle/auth" }, true},
		{"empty uri", func(h *Handler) { h.URI = "" }, true},
		{"non-http scheme", func(h *Handler) { h.URI = "ftp://auth.example.test/check" }, true},
		{"interval too small", func(h *Handler) {
			h.Interval = caddy.Duration(500 * time.Millisecond)
			h.Timeout = caddy.Duration(100 * time.Millisecond)
		}, true},
		{"timeout equals interval", func(h *Handler) {
			h.Interval = caddy.Duration(5 * time.Second)
			h.Timeout = caddy.Duration(5 * time.Second)
		}, true},
		{"timeout above interval", func(h *Handler) { h.Timeout = caddy.Duration(20 * time.Second) }, true},
		{"negative timeout", func(h *Handler) { h.Timeout = caddy.Duration(-time.Second) }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := valid()
			tt.mutate(&h)
			err := h.Validate()
			if tt.wantErr && err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}

// Test 8: Caddyfile parsing.
func TestUnmarshalCaddyfile(t *testing.T) {
	h := new(Handler)
	input := `stream_reauth {
		uri http://127.0.0.1:8032/_circle/auth
		interval 15s
		timeout 5s
		copy_headers Cookie
	}`
	if err := h.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err != nil {
		t.Fatalf("UnmarshalCaddyfile: %v", err)
	}
	if h.URI != "http://127.0.0.1:8032/_circle/auth" {
		t.Errorf("URI = %q", h.URI)
	}
	if h.Interval != caddy.Duration(15*time.Second) {
		t.Errorf("Interval = %s", time.Duration(h.Interval))
	}
	if h.Timeout != caddy.Duration(5*time.Second) {
		t.Errorf("Timeout = %s", time.Duration(h.Timeout))
	}
	if len(h.CopyHeaders) != 1 || h.CopyHeaders[0] != "Cookie" {
		t.Errorf("CopyHeaders = %v", h.CopyHeaders)
	}
	if err := h.Validate(); err != nil {
		t.Errorf("Validate after unmarshal: %v", err)
	}
}

// Only WebSocket upgrades are watched; other upgrades (h2c) pass through.
func TestNonWebsocketUpgradeUsesOriginalWriter(t *testing.T) {
	h := &Handler{URI: "http://127.0.0.1:1/auth"}
	rec := httptest.NewRecorder()
	req := upgradeRequest()
	req.Header.Set("Upgrade", "h2c")
	var got http.ResponseWriter
	if err := h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		got = w
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	if got != http.ResponseWriter(rec) {
		t.Fatalf("next received %T, want the original writer", got)
	}
}

// The wrapper keeps the half-close reverse_proxy relies on.
func TestTrackedConnForwardsCloseWrite(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			_, _ = c.Read(buf) // returns at the client's half-close
		}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn := &trackedConn{Conn: raw, done: make(chan struct{})}
	defer conn.Close()
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite over TCP: %v", err)
	}
	client, server := net.Pipe()
	defer server.Close()
	if err := (&trackedConn{Conn: client, done: make(chan struct{})}).CloseWrite(); err == nil {
		t.Fatal("CloseWrite without a write half must fail")
	}
}

// Revocation must also cancel the request context: reverse_proxy closes the
// backend on cancellation, which is the only way out when a copy toward the
// backend is blocked and closing the request body cannot interrupt it.
func TestRevokeCancelsExtendedConnectContext(t *testing.T) {
	var revoked atomic.Bool
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if revoked.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer auth.Close()

	h := newTestHandler(t, auth.URL, 50*time.Millisecond)

	clientSide, proxySide := net.Pipe()
	defer clientSide.Close()
	req := httptest.NewRequest(http.MethodConnect, "/socket.io/", proxySide)
	req.ProtoMajor = 3
	req.Proto = "websocket"

	served := make(chan error, 1)
	go func() {
		served <- h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			// Stand-in for reverse_proxy's backend-close goroutine; the body
			// is never read, as when the copy to the backend is blocked.
			<-r.Context().Done()
			return r.Context().Err()
		}))
	}()

	select {
	case <-served:
		t.Fatal("stream ended before revocation")
	case <-time.After(200 * time.Millisecond):
	}
	revoked.Store(true)
	select {
	case <-served:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("request context not cancelled after revocation")
	}
}
