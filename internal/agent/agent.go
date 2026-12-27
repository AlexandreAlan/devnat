package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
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
	Relay     string                        // relay base URL, e.g. wss://devnat.example.com
	Local     string                        // local target, e.g. http://127.0.0.1:8080
	Token     string
	Subdomain string                        // requested subdomain (random if empty)
	Password  string                        // optional password required by visitors
	Expires   time.Duration                 // optional tunnel lifetime (0 = no expiry)
	Dashboard string                        // local dashboard address; empty disables it
	OnReady   func(tunnel.RegisterResponse) // optional hook invoked once tunnel is open
}

// Agent forwards HTTP traffic from the relay to a local service.
type Agent struct {
	cfg      Config
	localURL *url.URL
	insp     *inspector

	metaMu    sync.RWMutex
	publicURL string
	expiresAt *time.Time
}

// New validates the configuration and builds an HTTP agent.
func New(cfg Config) (*Agent, error) {
	lu, err := url.Parse(cfg.Local)
	if err != nil || lu.Host == "" {
		return nil, fmt.Errorf("invalid local target %q", cfg.Local)
	}
	if cfg.Expires < 0 || (cfg.Expires > 0 && cfg.Expires < time.Second) {
		return nil, fmt.Errorf("invalid --expires %v (must be 0 or at least 1s)", cfg.Expires)
	}
	return &Agent{cfg: cfg, localURL: lu, insp: newInspector(250)}, nil
}

// Run connects to the relay and serves tunnelled requests until the context
// is cancelled, the tunnel expires, or the connection drops.
func (a *Agent) Run(ctx context.Context) error {
	if a.cfg.Dashboard != "" {
		go a.serveDashboard(ctx)
	}

	wsURL := strings.TrimRight(a.cfg.Relay, "/") + tunnel.TunnelPath
	c, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		return fmt.Errorf("connect relay: %w", err)
	}

	if err := wsjson.Write(ctx, c, tunnel.RegisterRequest{
		Token:      a.cfg.Token,
		Mode:       tunnel.ModeHTTP,
		Subdomain:  a.cfg.Subdomain,
		Password:   a.cfg.Password,
		ExpiresSec: int64(a.cfg.Expires / time.Second),
	}); err != nil {
		c.Close(websocket.StatusInternalError, "register write")
		return fmt.Errorf("register: %w", err)
	}

	var resp tunnel.RegisterResponse
	if err := wsjson.Read(ctx, c, &resp); err != nil {
		c.Close(websocket.StatusInternalError, "register read")
		return fmt.Errorf("register response: %w", err)
	}
	if !resp.OK {
		c.Close(websocket.StatusNormalClosure, "rejected")
		return fmt.Errorf("relay rejected tunnel: %s", resp.Error)
	}

	a.setMeta(resp.URL, resp.ExpiresAt)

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
	if a.cfg.Dashboard != "" {
		log.Printf("dashboard   http://%s", a.cfg.Dashboard)
	}

	nc := tunnel.NetConn(context.Background(), c)
	sess, err := smux.Server(nc, tunnel.SmuxConfig())
	if err != nil {
		c.Close(websocket.StatusInternalError, "mux init")
		return fmt.Errorf("mux: %w", err)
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

	go func() {
		<-ctx.Done()
		_ = sess.Close()
	}()

	srv := &http.Server{Handler: a.proxyHandler()}
	err = srv.Serve(&smuxListener{sess: sess})
	if ctx.Err() != nil {
		return nil
	}
	if expired.Load() || (resp.ExpiresAt != nil && !time.Now().Before(resp.ExpiresAt.Add(-time.Second))) {
		log.Printf("tunnel expired (%s)", resp.URL)
		return nil
	}
	return err
}

func (a *Agent) setMeta(pubURL string, expiresAt *time.Time) {
	a.metaMu.Lock()
	defer a.metaMu.Unlock()
	a.publicURL = pubURL
	a.expiresAt = expiresAt
}

func (a *Agent) getMeta() (pubURL string, expiresAt *time.Time) {
	a.metaMu.RLock()
	defer a.metaMu.RUnlock()
	return a.publicURL, a.expiresAt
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
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		rp.ServeHTTP(sw, r)
		a.insp.record(reqRecord{
			Time:       start,
			Method:     r.Method,
			Path:       r.URL.RequestURI(),
			Status:     sw.status,
			DurationMs: time.Since(start).Milliseconds(),
		})
	})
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
