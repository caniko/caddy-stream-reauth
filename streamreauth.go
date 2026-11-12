// Package streamreauth implements a Caddy HTTP handler that periodically
// re-authorizes a hijacked WebSocket connection and closes it once the
// authorization endpoint stops accepting the user's session.
//
// Caddy's forward_auth only runs at request time. After reverse_proxy
// hijacks the connection for a protocol upgrade, the stream can outlive the
// session that opened it. This handler wraps the ResponseWriter of upgrade
// requests, keeps the hijacked net.Conn, and polls the auth endpoint while
// the stream is open.
package streamreauth

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(new(Handler))
}

const (
	defaultInterval = 15 * time.Second
	defaultTimeout  = 5 * time.Second
)

var defaultCopyHeaders = []string{"Cookie", "Authorization"}

var errNoWriteHalf = errors.New("connection has no write half to close")

// Handler periodically re-authorizes hijacked (WebSocket) connections.
type Handler struct {
	// URI is the absolute http(s) URL of the authorization endpoint.
	URI string `json:"uri,omitempty"`

	// Interval between authorization checks. Defaults to 15s.
	Interval caddy.Duration `json:"interval,omitempty"`

	// Timeout is the per-check timeout. Defaults to 5s and must be shorter
	// than Interval.
	Timeout caddy.Duration `json:"timeout,omitempty"`

	// CopyHeaders lists request header names forwarded on every check.
	// Defaults to ["Cookie", "Authorization"].
	CopyHeaders []string `json:"copy_headers,omitempty"`

	logger *zap.Logger
	ctx    context.Context
	cancel context.CancelFunc
	client *http.Client
	once   sync.Once
}

// CaddyModule returns the Caddy module information.
func (*Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.stream_reauth",
		New: func() caddy.Module { return new(Handler) },
	}
}

// Provision sets up defaults, the HTTP client, and the handler lifetime.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger()
	h.setup()
	return nil
}

// Validate checks the handler configuration.
func (h *Handler) Validate() error {
	u, err := url.Parse(h.URI)
	if err != nil {
		return fmt.Errorf("parsing uri: %w", err)
	}
	if !u.IsAbs() || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("uri must be an absolute http(s) URL, got %q", h.URI)
	}
	interval := h.interval()
	if interval < time.Second {
		return fmt.Errorf("interval must be at least 1s, got %s", interval)
	}
	timeout := h.timeout()
	if timeout <= 0 {
		return fmt.Errorf("timeout must be positive, got %s", timeout)
	}
	if timeout >= interval {
		return fmt.Errorf("timeout (%s) must be less than interval (%s)", timeout, interval)
	}
	return nil
}

// Cleanup stops check goroutines without closing their connections.
// The connections belong to reverse_proxy, which closes them itself.
func (h *Handler) Cleanup() error {
	if h.cancel != nil {
		h.cancel()
	}
	return nil
}

// ServeHTTP watches WebSocket streams and leaves every other request on the
// original ResponseWriter.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if isExtendedConnectWebsocket(r) {
		// HTTP/2 and HTTP/3 WebSockets are not hijacked: reverse_proxy reads
		// the client side from the request body for as long as next runs.
		// Revocation closes the body and cancels the request context, which
		// makes reverse_proxy close the backend too (streaming.go, "Ensure
		// that the cancellation of a request closes the backend"), so neither
		// direction outlives it even when a copy is blocked on backpressure.
		h.setup()
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		body := &trackedBody{ReadCloser: r.Body, done: make(chan struct{})}
		r = r.WithContext(ctx)
		r.Body = body
		defer body.Close()
		go h.watch(body.done, func() error { cancel(); return body.Close() }, h.snapshot(r))
		return next.ServeHTTP(w, r)
	}
	if !isUpgradeRequest(r) {
		return next.ServeHTTP(w, r)
	}
	h.setup()
	return next.ServeHTTP(&hijackWriter{ResponseWriter: w, handler: h, req: r}, r)
}

func (h *Handler) setup() {
	h.once.Do(func() {
		if h.logger == nil {
			h.logger = zap.NewNop()
		}
		if h.Interval == 0 {
			h.Interval = caddy.Duration(defaultInterval)
		}
		if h.Timeout == 0 {
			h.Timeout = caddy.Duration(defaultTimeout)
		}
		if len(h.CopyHeaders) == 0 {
			h.CopyHeaders = append([]string(nil), defaultCopyHeaders...)
		}
		for i, name := range h.CopyHeaders {
			h.CopyHeaders[i] = http.CanonicalHeaderKey(name)
		}
		h.ctx, h.cancel = context.WithCancel(context.Background())
		h.client = &http.Client{
			Timeout: time.Duration(h.Timeout),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
}

func (h *Handler) interval() time.Duration {
	if h.Interval == 0 {
		return defaultInterval
	}
	return time.Duration(h.Interval)
}

func (h *Handler) timeout() time.Duration {
	if h.Timeout == 0 {
		return defaultTimeout
	}
	return time.Duration(h.Timeout)
}

// watch polls the auth endpoint until the stream closes (done), the handler
// is cleaned up, or the endpoint revokes the session (closeStream).
func (h *Handler) watch(done <-chan struct{}, closeStream func() error, snap requestSnapshot) {
	ticker := time.NewTicker(h.interval())
	defer ticker.Stop()
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-done:
			return
		case <-ticker.C:
			status, err := h.check(snap)
			if h.ctx.Err() != nil {
				// Cleaned up mid-check: never act on a stale answer.
				return
			}
			if err != nil {
				h.logger.Warn("stream reauth check failed, keeping stream",
					zap.String("remote", snap.remoteAddr), zap.Error(err))
				continue
			}
			switch {
			case status >= 200 && status < 300:
				// Authorized.
			case status >= 300 && status < 500:
				h.logger.Info("stream reauth revoked stream",
					zap.String("remote", snap.remoteAddr), zap.Int("status", status))
				_ = closeStream()
				return
			default:
				h.logger.Warn("stream reauth endpoint error, keeping stream",
					zap.String("remote", snap.remoteAddr), zap.Int("status", status))
			}
		}
	}
}

func (h *Handler) check(snap requestSnapshot) (int, error) {
	req, err := http.NewRequestWithContext(h.ctx, http.MethodGet, h.URI, nil)
	if err != nil {
		return 0, err
	}
	for name, values := range snap.headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	req.Header.Set("X-Forwarded-Method", snap.method)
	req.Header.Set("X-Forwarded-Uri", snap.uri)
	req.Header.Set("X-Forwarded-Host", snap.host)
	req.Header.Set("X-Forwarded-Proto", snap.proto)
	req.Header.Set("X-Forwarded-For", snap.clientIP)

	resp, err := h.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

// requestSnapshot holds the values copied from the original request when
// the connection is hijacked.
type requestSnapshot struct {
	method     string
	uri        string
	host       string
	proto      string
	clientIP   string
	remoteAddr string
	headers    http.Header
}

func (h *Handler) snapshot(r *http.Request) requestSnapshot {
	snap := requestSnapshot{
		method:     r.Method,
		uri:        r.URL.RequestURI(),
		host:       r.Host,
		proto:      "http",
		clientIP:   clientIP(r.RemoteAddr),
		remoteAddr: r.RemoteAddr,
		headers:    make(http.Header, len(h.CopyHeaders)),
	}
	if snap.uri == "" {
		snap.uri = "/"
	}
	if r.TLS != nil {
		snap.proto = "https"
	}
	for _, name := range h.CopyHeaders {
		if values := r.Header.Values(name); len(values) > 0 {
			snap.headers[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
		}
	}
	return snap
}

// hijackWriter intercepts Hijack so the handler can observe the connection.
type hijackWriter struct {
	http.ResponseWriter
	handler *Handler
	req     *http.Request
}

func (w *hijackWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *hijackWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	tracked := &trackedConn{Conn: conn, done: make(chan struct{})}
	go w.handler.watch(tracked.done, tracked.Close, w.handler.snapshot(w.req))
	return tracked, brw, nil
}

// trackedConn signals done on the first Close, so whoever closes the
// connection (reverse_proxy or this handler) stops the watch goroutine.
type trackedConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

// CloseWrite keeps reverse_proxy's half-close (streaming.go copyFromBackend)
// working through the wrapper. Without a write half it fails, and Caddy ends
// the tunnel, as it does for a conn that lacks CloseWrite.
func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errNoWriteHalf
}

// trackedBody is the client side of an HTTP/2 or HTTP/3 WebSocket.
type trackedBody struct {
	io.ReadCloser
	done chan struct{}
	once sync.Once
}

func (b *trackedBody) Close() error {
	b.once.Do(func() { close(b.done) })
	return b.ReadCloser.Close()
}

// isExtendedConnectWebsocket matches RFC 8441/9220 WebSockets the way
// reverse_proxy does (caddy v2.11.7 reverseproxy.go ServeHTTP).
func isExtendedConnectWebsocket(r *http.Request) bool {
	return r.Method == http.MethodConnect &&
		((r.ProtoMajor == 2 && r.Header.Get(":protocol") == "websocket") ||
			(r.ProtoMajor == 3 && r.Proto == "websocket"))
}

// isUpgradeRequest matches HTTP/1.1 WebSocket upgrades only.
func isUpgradeRequest(r *http.Request) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, value := range r.Header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// Interface assertions.
var (
	_ caddy.Module                = (*Handler)(nil)
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.Validator             = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ http.Hijacker               = (*hijackWriter)(nil)
	_ http.Flusher                = (*hijackWriter)(nil)
)
