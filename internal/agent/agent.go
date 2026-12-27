package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/xtaci/smux"

	"github.com/alexandrealan/devnat/internal/tunnel"
)

// Config configures the HTTP agent (tunnel client).
type Config struct {
	Relay             string                        // relay base URL, e.g. wss://devnat.example.com
	Local             string                        // local target, e.g. http://127.0.0.1:8080
	Token             string
	Subdomain         string                        // requested subdomain (random if empty)
	CustomDomain      string                        // optional custom FQDN CNAME'd to the relay
	Password          string                        // optional password required by visitors
	Expires           time.Duration                 // optional tunnel lifetime (0 = no expiry)
	Dashboard         string                        // local dashboard address; empty disables it
	Reconnect         bool                          // automatically reconnect on unexpected disconnects
	ReconnectMinDelay time.Duration                 // initial backoff delay (default 1s)
	ReconnectMaxDelay time.Duration                 // max backoff delay (default 30s)
	OnReady           func(tunnel.RegisterResponse) // optional hook invoked once tunnel is open
}

// Agent forwards HTTP traffic from the relay to a local service.
type Agent struct {
	cfg      Config
	localURL *url.URL
	insp     *inspector

	metaMu    sync.RWMutex
	publicURL string
	expiresAt *time.Time
	connected bool
}

// New validates the configuration and builds an HTTP agent.
func New(cfg Config) (*Agent, error) {
	lu, err := url.Parse(cfg.Local)
	if err != nil || lu.Host == "" {
		return nil, fmt.Errorf("invalid local target %q", cfg.Local)
	}
	if strings.TrimSpace(cfg.Subdomain) != "" && strings.TrimSpace(cfg.CustomDomain) != "" {
		return nil, errors.New("cannot use both --subdomain and --domain")
	}
	if cfg.Expires < 0 || (cfg.Expires > 0 && cfg.Expires < time.Second) {
		return nil, fmt.Errorf("invalid --expires %v (must be 0 or at least 1s)", cfg.Expires)
	}
	return &Agent{cfg: cfg, localURL: lu, insp: newInspector(250)}, nil
}

// Run connects to the relay and serves tunnelled requests until the context
// is cancelled, the tunnel expires, or (when Reconnect is false) the
// connection drops.
func (a *Agent) Run(ctx context.Context) error {
	if a.cfg.Dashboard != "" {
		go a.serveDashboard(ctx)
		log.Printf("dashboard   http://%s", a.cfg.Dashboard)
	}

	bo := newBackoff(a.cfg.ReconnectMinDelay, a.cfg.ReconnectMaxDelay)
	desiredSub := a.cfg.Subdomain
	desiredCustom := a.cfg.CustomDomain
	var deadline time.Time
	hasConnected := false

	for {
		var expiresSec int64
		if !deadline.IsZero() {
			rem := time.Until(deadline)
			if rem < time.Second {
				log.Printf("tunnel expired")
				return nil
			}
			expiresSec = int64(rem / time.Second)
		} else if a.cfg.Expires > 0 {
			expiresSec = int64(a.cfg.Expires / time.Second)
		}

		start := time.Now()
		reg, expired, err := a.runOnce(ctx, desiredSub, desiredCustom, expiresSec, hasConnected)
		a.setConnected(false)

		if reg.CustomDomain != "" {
			desiredCustom = reg.CustomDomain
			hasConnected = true
		} else if reg.Subdomain != "" {
			desiredSub = reg.Subdomain
			hasConnected = true
		}
		if reg.ExpiresAt != nil && deadline.IsZero() {
			deadline = *reg.ExpiresAt
		}

		if ctx.Err() != nil || expired {
			return nil
		}
		if !a.cfg.Reconnect || isPermanent(err) {
			return err
		}

		if hasConnected && time.Since(start) >= 10*time.Second {
			bo.reset()
		}
		wait := bo.next()
		log.Printf("connection lost (%v); reconnecting in %s...", err, wait.Round(10*time.Millisecond))
		if !sleepCtx(ctx, wait) {
			return nil
		}
	}
}

func (a *Agent) runOnce(ctx context.Context, subdomain, customDomain string, expiresSec int64, reconnecting bool) (tunnel.RegisterResponse, bool, error) {
	wsURL := strings.TrimRight(a.cfg.Relay, "/") + tunnel.TunnelPath
	c, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		return tunnel.RegisterResponse{}, false, fmt.Errorf("connect relay: %w", err)
	}

	if err := wsjson.Write(ctx, c, tunnel.RegisterRequest{
		Token:        a.cfg.Token,
		Mode:         tunnel.ModeHTTP,
		Subdomain:    subdomain,
		CustomDomain: customDomain,
		Password:     a.cfg.Password,
		ExpiresSec:   expiresSec,
	}); err != nil {
		c.Close(websocket.StatusInternalError, "register write")
		return tunnel.RegisterResponse{}, false, fmt.Errorf("register: %w", err)
	}

	var resp tunnel.RegisterResponse
	if err := wsjson.Read(ctx, c, &resp); err != nil {
		c.Close(websocket.StatusInternalError, "register read")
		return tunnel.RegisterResponse{}, false, fmt.Errorf("register response: %w", err)
	}
	if !resp.OK {
		c.Close(websocket.StatusNormalClosure, "rejected")
		rejErr := fmt.Errorf("relay rejected tunnel: %s", resp.Error)
		if !reconnecting || !isRetryableRejection(resp.Error) {
			return tunnel.RegisterResponse{}, false, permanentError{err: rejErr}
		}
		return tunnel.RegisterResponse{}, false, rejErr
	}

	a.setMeta(resp.URL, resp.ExpiresAt, true)

	var tags []string
	if a.cfg.Password != "" {
		tags = append(tags, "protected")
	}
	if resp.ExpiresAt != nil {
		rem := time.Until(*resp.ExpiresAt).Round(time.Second)
		if rem < 0 {
			rem = 0
		}
		tags = append(tags, fmt.Sprintf("expires in %s", rem))
	}
	tagSuffix := ""
	if len(tags) > 0 {
		tagSuffix = "  [" + strings.Join(tags, ", ") + "]"
	}
	log.Printf("tunnel up   %s  ->  %s%s", resp.URL, a.cfg.Local, tagSuffix)

	nc := tunnel.NetConn(context.Background(), c)
	sess, err := smux.Server(nc, tunnel.SmuxConfig())
	if err != nil {
		c.Close(websocket.StatusInternalError, "mux init")
		return resp, false, fmt.Errorf("mux: %w", err)
	}
	defer sess.Close()

	var expired atomic.Bool
	if resp.ExpiresAt != nil {
		timer := time.AfterFunc(time.Until(*resp.ExpiresAt), func() {
			expired.Store(true)
			_ = sess.Close()
		})
		defer timer.Stop()
	}

	if a.cfg.OnReady != nil {
		a.cfg.OnReady(resp)
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = sess.Close()
		case <-done:
		}
	}()

	srv := &http.Server{Handler: a.proxyHandler()}
	err = srv.Serve(&smuxListener{sess: sess})
	if ctx.Err() != nil {
		return resp, false, nil
	}
	if expired.Load() || (resp.ExpiresAt != nil && !time.Now().Before(resp.ExpiresAt.Add(-time.Second))) {
		log.Printf("tunnel expired (%s)", resp.URL)
		return resp, true, nil
	}
	return resp, false, err
}

func (a *Agent) setMeta(pubURL string, expiresAt *time.Time, connected bool) {
	a.metaMu.Lock()
	defer a.metaMu.Unlock()
	a.publicURL = pubURL
	a.expiresAt = expiresAt
	a.connected = connected
}

func (a *Agent) setConnected(connected bool) {
	a.metaMu.Lock()
	defer a.metaMu.Unlock()
	a.connected = connected
}

func (a *Agent) getMeta() (pubURL string, expiresAt *time.Time, connected bool) {
	a.metaMu.RLock()
	defer a.metaMu.RUnlock()
	return a.publicURL, a.expiresAt, a.connected
}

func (a *Agent) proxyHandler() http.Handler {
	rp := httputil.NewSingleHostReverseProxy(a.localURL)
	director := rp.Director
	rp.Director = func(req *http.Request) {
		director(req)
		req.Host = a.localURL.Host
	}
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprintf(w, "devnat: local service unreachable at %s: %v", a.cfg.Local, err)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqHeadersRaw := r.Header.Clone()
		reqPath := r.URL.RequestURI()
		reqBody, reqTrunc := captureRequestBody(r)

		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		rp.ServeHTTP(sw, r)

		a.insp.record(reqRecord{
			Time:          start,
			Method:        r.Method,
			Path:          reqPath,
			Status:        sw.status,
			DurationMs:    time.Since(start).Milliseconds(),
			ReqHeaders:    sanitizeHeaders(reqHeadersRaw),
			ReqBody:       formatBodyPreview(reqBody, reqHeadersRaw.Get("Content-Type")),
			ReqTrunc:      reqTrunc,
			RespHeaders:   sanitizeHeaders(w.Header()),
			RespBody:      formatBodyPreview(sw.body.Bytes(), w.Header().Get("Content-Type")),
			RespTrunc:     sw.truncated,
			rawReqHeaders: reqHeadersRaw,
			rawReqBody:    reqBody,
		})
	})
}

type multiReadCloser struct {
	io.Reader
	io.Closer
}

func captureRequestBody(r *http.Request) (captured []byte, truncated bool) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, false
	}
	origBody := r.Body
	buf, _ := io.ReadAll(io.LimitReader(origBody, maxCaptureBytes+1))
	if len(buf) > maxCaptureBytes {
		truncated = true
		captured = append([]byte(nil), buf[:maxCaptureBytes]...)
	} else {
		captured = buf
	}
	r.Body = &multiReadCloser{
		Reader: io.MultiReader(bytes.NewReader(buf), origBody),
		Closer: origBody,
	}
	return captured, truncated
}

// smuxListener turns a multiplexer session into a net.Listener: each accepted
// stream is one inbound connection that http.Server serves.
type smuxListener struct{ sess *smux.Session }

func (l *smuxListener) Accept() (net.Conn, error) { return l.sess.AcceptStream() }
func (l *smuxListener) Close() error              { return l.sess.Close() }
func (l *smuxListener) Addr() net.Addr            { return muxAddr{} }

type muxAddr struct{}

func (muxAddr) Network() string { return "smux" }
func (muxAddr) String() string  { return "devnat" }

type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	body        bytes.Buffer
	truncated   bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.wroteHeader = true
	if !w.truncated {
		rem := maxCaptureBytes - w.body.Len()
		if rem > 0 {
			if len(b) > rem {
				w.body.Write(b[:rem])
				w.truncated = true
			} else {
				w.body.Write(b)
			}
		} else if len(b) > 0 {
			w.truncated = true
		}
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap exposes the underlying ResponseWriter for http.ResponseController
// (required for SSE flushing and streaming responses).
func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Flush forwards flushes to the underlying writer when supported.
func (w *statusWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

// Hijack forwards connection hijacking so WebSocket upgrades pass through the
// reverse proxy intact.
func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacking not supported")
	}
	return hj.Hijack()
}
