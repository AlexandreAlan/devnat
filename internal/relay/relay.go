package relay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/xtaci/smux"

	"github.com/alexandrealan/devnat/internal/tunnel"
)

// Config configures the relay gateway.
type Config struct {
	Addr               string        // listen address, e.g. ":443" or ":8000"
	Domain             string        // public base domain, e.g. "devnat.example.com"
	Token              string        // shared secret; empty disables auth (unless TokensFile/Users is set)
	TokensFile         string        // optional JSON/YAML file with per-user tokens, quotas, and reserved domains
	Users              []UserConfig  // optional inline multi-user definitions (overrides nothing if empty)
	Email              string        // ACME contact email (used when TLS is enabled)
	Dev                bool          // dev mode: plain HTTP, no TLS
	TCPPorts           string        // allowed port range for raw TCP tunnels, e.g. "10000-10100"
	MaxTTL             time.Duration // optional maximum tunnel lifetime (0 = unlimited)
	MaxTunnels         int           // optional cap on total active tunnels (0 = unlimited)
	AllowCustomDomains bool          // allow CNAME custom domains with on-demand TLS (requires auth in prod)
	AuthMaxFailures    int           // failed password attempts allowed per window (default 10)
	AuthWindow         time.Duration // password rate-limit window (default 1m)
}

// Server is the public relay/gateway.
type Server struct {
	cfg       Config
	domain    string
	registry  *registry
	tcpPool   *tcpPool
	authLimit *authLimiter
	users     *userRegistry
}

// New validates the configuration and builds a relay server.
func New(cfg Config) (*Server, error) {
	pool, err := newTCPPool(cfg.TCPPorts)
	if err != nil {
		return nil, err
	}
	if cfg.MaxTTL < 0 {
		return nil, errors.New("relay: --max-ttl must be non-negative")
	}
	if cfg.MaxTunnels < 0 {
		return nil, errors.New("relay: --max-tunnels must be non-negative")
	}

	domain := strings.ToLower(strings.TrimSpace(cfg.Domain))
	var users *userRegistry
	if strings.TrimSpace(cfg.TokensFile) != "" {
		users, err = loadUsersFile(cfg.TokensFile, domain)
		if err != nil {
			return nil, err
		}
	} else if len(cfg.Users) > 0 {
		users, err = newUserRegistry(cfg.Users, domain)
		if err != nil {
			return nil, err
		}
	}

	hasAuth := strings.TrimSpace(cfg.Token) != "" || users != nil
	if cfg.AllowCustomDomains && !cfg.Dev && !hasAuth {
		return nil, errors.New("relay: --allow-custom-domains requires --token or --tokens-file in production")
	}
	return &Server{
		cfg:       cfg,
		domain:    domain,
		registry:  newRegistry(),
		tcpPool:   pool,
		authLimit: newAuthLimiter(cfg.AuthMaxFailures, cfg.AuthWindow),
		users:     users,
	}, nil
}

// ServeHTTP implements http.Handler, routing agent registrations, landing
// requests, and subdomain visitor traffic.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handle(w, r)
}

// Close terminates all active HTTP and TCP tunnel sessions on the relay.
func (s *Server) Close() {
	s.registry.closeAll()
	s.tcpPool.closeAll()
}

// Run starts the relay and blocks until the context is cancelled or the
// listener fails.
func (s *Server) Run(ctx context.Context) error {
	if s.domain == "" {
		return errors.New("relay: --domain is required (e.g. devnat.example.com)")
	}

	srv := &http.Server{
		Addr:              s.cfg.Addr,
		Handler:           s,
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		<-ctx.Done()
		s.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	scheme := "https"
	if s.cfg.Dev {
		scheme = "http"
	}
	log.Printf("relay: %s://*.%s listening on %s (dev=%v, tcp=%q, customDomains=%v)",
		scheme, s.domain, s.cfg.Addr, s.cfg.Dev, s.cfg.TCPPorts, s.cfg.AllowCustomDomains)

	var err error
	if s.cfg.Dev {
		err = srv.ListenAndServe()
	} else {
		err = s.listenAndServeTLS(srv)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(strings.TrimSuffix(hostname(r.Host), "."))

	// Subdomain under base domain.
	if sub := s.subdomain(host); sub != "" {
		entry, ok := s.registry.get(sub)
		if !ok {
			http.Error(w, fmt.Sprintf("devnat: no active tunnel for %q", sub), http.StatusNotFound)
			return
		}
		s.serveVisitorEntry(w, r, entry)
		return
	}

	// Custom domain (CNAME -> relay).
	if entry, ok := s.registry.getCustom(host); ok {
		s.serveVisitorEntry(w, r, entry)
		return
	}

	// Apex domain or direct IP: agent registration endpoint or landing page.
	if host == s.domain || host == "" || net.ParseIP(host) != nil {
		if r.URL.Path == tunnel.TunnelPath {
			s.handleAgent(w, r)
			return
		}
		s.handleLanding(w, r)
		return
	}

	http.Error(w, fmt.Sprintf("devnat: no active tunnel for %q", host), http.StatusNotFound)
}

func (s *Server) handleAgent(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// Agents are CLI clients, not browsers, so the same-origin check
		// does not apply.
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}

	ctx := r.Context()

	var req tunnel.RegisterRequest
	readCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	err = wsjson.Read(readCtx, c, &req)
	cancel()
	if err != nil {
		c.Close(websocket.StatusProtocolError, "register read failed")
		return
	}

	var user *userPolicy
	if s.users != nil || s.cfg.Token != "" {
		if u, ok := s.users.authenticate(req.Token); ok {
			user = u
		} else if s.cfg.Token != "" && constantTimeEqual(req.Token, s.cfg.Token) {
			// Global shared token authenticated.
		} else {
			_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: "invalid token"})
			c.Close(websocket.StatusPolicyViolation, "invalid token")
			return
		}
	}

	if s.cfg.MaxTunnels > 0 && s.registry.count()+s.tcpPool.count() >= s.cfg.MaxTunnels {
		msg := "relay tunnel limit reached"
		_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: msg})
		c.Close(websocket.StatusPolicyViolation, msg)
		return
	}

	if user != nil && user.maxTunnels > 0 {
		active := s.registry.countByOwner(user.name) + s.tcpPool.countByOwner(user.name)
		if active >= user.maxTunnels {
			msg := fmt.Sprintf("user tunnel limit reached (%d)", user.maxTunnels)
			_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: msg})
			c.Close(websocket.StatusPolicyViolation, msg)
			return
		}
	}

	expiresAt, err := s.resolveExpiry(req.ExpiresSec)
	if err != nil {
		_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: err.Error()})
		c.Close(websocket.StatusPolicyViolation, err.Error())
		return
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = tunnel.ModeHTTP
	}

	switch mode {
	case tunnel.ModeHTTP:
		s.handleHTTPAgent(ctx, c, req, user, expiresAt)
	case tunnel.ModeTCP:
		s.handleTCPAgent(ctx, c, req, user, expiresAt)
	default:
		msg := fmt.Sprintf("unsupported tunnel mode: %q", req.Mode)
		_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: msg})
		c.Close(websocket.StatusPolicyViolation, msg)
	}
}

func (s *Server) handleHTTPAgent(ctx context.Context, c *websocket.Conn, req tunnel.RegisterRequest, user *userPolicy, expiresAt time.Time) {
	hasSub := strings.TrimSpace(req.Subdomain) != ""
	hasCustom := strings.TrimSpace(req.CustomDomain) != ""
	if hasSub && hasCustom {
		msg := "cannot specify both subdomain and custom_domain"
		_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: msg})
		c.Close(websocket.StatusPolicyViolation, msg)
		return
	}

	owner := ""
	if user != nil {
		owner = user.name
	}

	var (
		sub          string
		customDomain string
		pubURL       string
	)

	if hasCustom {
		var err error
		customDomain, err = normalizeCustomDomain(req.CustomDomain, s.domain)
		if err != nil {
			_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: err.Error()})
			c.Close(websocket.StatusPolicyViolation, err.Error())
			return
		}
		if !s.cfg.AllowCustomDomains && !s.cfg.Dev && !s.users.hasCustomDomainOwner(customDomain) {
			msg := "custom domains are disabled on this relay (configure --allow-custom-domains)"
			_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: msg})
			c.Close(websocket.StatusPolicyViolation, msg)
			return
		}
		if err := s.users.canUseCustomDomain(user, customDomain); err != nil {
			_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: err.Error()})
			c.Close(websocket.StatusPolicyViolation, err.Error())
			return
		}
		if !s.registry.reserveCustom(customDomain, owner, req.Password, expiresAt) {
			msg := "custom domain in use: " + customDomain
			_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: msg})
			c.Close(websocket.StatusPolicyViolation, msg)
			return
		}
		defer s.registry.removeCustom(customDomain)
		pubURL = s.publicHostURL(customDomain)
	} else if hasSub {
		sub = normalizeSub(req.Subdomain)
		if sub == "" {
			msg := "invalid or reserved subdomain: " + req.Subdomain
			_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: msg})
			c.Close(websocket.StatusPolicyViolation, msg)
			return
		}
		if err := s.users.canUseSubdomain(user, sub); err != nil {
			_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: err.Error()})
			c.Close(websocket.StatusPolicyViolation, err.Error())
			return
		}
		if !s.registry.reserve(sub, owner, req.Password, expiresAt) {
			msg := "subdomain in use: " + sub
			_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: msg})
			c.Close(websocket.StatusPolicyViolation, msg)
			return
		}
		defer s.registry.remove(sub)
		pubURL = s.publicURL(sub)
	} else {
		if err := s.users.canUseRandomSubdomain(user); err != nil {
			_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: err.Error()})
			c.Close(websocket.StatusPolicyViolation, err.Error())
			return
		}
		reserved := false
		for range 5 {
			sub = randomSub()
			if s.users.canUseSubdomain(user, sub) != nil {
				continue
			}
			if s.registry.reserve(sub, owner, req.Password, expiresAt) {
				reserved = true
				break
			}
		}
		if !reserved {
			_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: "failed to allocate subdomain"})
			c.Close(websocket.StatusInternalError, "subdomain allocation failed")
			return
		}
		defer s.registry.remove(sub)
		pubURL = s.publicURL(sub)
	}

	resp := tunnel.RegisterResponse{
		OK:           true,
		Mode:         tunnel.ModeHTTP,
		URL:          pubURL,
		Subdomain:    sub,
		CustomDomain: customDomain,
	}
	if !expiresAt.IsZero() {
		resp.ExpiresAt = &expiresAt
	}

	// Confirm registration before the binary multiplexer takes over the
	// connection (the JSON handshake must complete first).
	if err := wsjson.Write(ctx, c, resp); err != nil {
		c.Close(websocket.StatusInternalError, "register write failed")
		return
	}

	nc := tunnel.NetConn(context.Background(), c)
	sess, err := smux.Client(nc, tunnel.SmuxConfig())
	if err != nil {
		c.Close(websocket.StatusInternalError, "mux init failed")
		return
	}
	defer sess.Close()
	if customDomain != "" {
		s.registry.bindCustom(customDomain, sess)
	} else {
		s.registry.bind(sub, sess)
	}

	if !expiresAt.IsZero() {
		timer := time.AfterFunc(time.Until(expiresAt), func() {
			log.Printf("relay: tunnel expired %s", pubURL)
			_ = sess.Close()
		})
		defer timer.Stop()
	}

	if owner != "" {
		log.Printf("relay: tunnel opened  %s (user=%s, protected=%v)", pubURL, owner, req.Password != "")
	} else {
		log.Printf("relay: tunnel opened  %s (protected=%v)", pubURL, req.Password != "")
	}
	defer log.Printf("relay: tunnel closed  %s", pubURL)

	// The agent does not open streams toward the relay; AcceptStream blocks
	// until the session dies, which is our signal to clean up.
	for {
		if _, err := sess.AcceptStream(); err != nil {
			return
		}
	}
}

func (s *Server) handleTCPAgent(ctx context.Context, c *websocket.Conn, req tunnel.RegisterRequest, user *userPolicy, expiresAt time.Time) {
	if err := s.users.canUseTCP(user); err != nil {
		_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: err.Error()})
		c.Close(websocket.StatusPolicyViolation, err.Error())
		return
	}

	owner := ""
	if user != nil {
		owner = user.name
	}

	ln, port, err := s.tcpPool.listen(req.RemotePort, owner, s.cfg.Dev)
	if err != nil {
		_ = wsjson.Write(ctx, c, tunnel.RegisterResponse{OK: false, Error: err.Error()})
		c.Close(websocket.StatusPolicyViolation, err.Error())
		return
	}
	defer ln.Close()
	defer s.tcpPool.release(port)

	pubURL := fmt.Sprintf("tcp://%s:%d", s.domain, port)
	resp := tunnel.RegisterResponse{
		OK:   true,
		Mode: tunnel.ModeTCP,
		URL:  pubURL,
		Port: port,
	}
	if !expiresAt.IsZero() {
		resp.ExpiresAt = &expiresAt
	}

	if err := wsjson.Write(ctx, c, resp); err != nil {
		c.Close(websocket.StatusInternalError, "register write failed")
		return
	}

	nc := tunnel.NetConn(context.Background(), c)
	sess, err := smux.Client(nc, tunnel.SmuxConfig())
	if err != nil {
		c.Close(websocket.StatusInternalError, "mux init failed")
		return
	}
	defer sess.Close()
	s.tcpPool.bindSession(port, sess)

	if !expiresAt.IsZero() {
		timer := time.AfterFunc(time.Until(expiresAt), func() {
			log.Printf("relay: tunnel expired %s", pubURL)
			_ = ln.Close()
			_ = sess.Close()
		})
		defer timer.Stop()
	}

	if owner != "" {
		log.Printf("relay: tunnel opened  %s (user=%s)", pubURL, owner)
	} else {
		log.Printf("relay: tunnel opened  %s", pubURL)
	}
	defer log.Printf("relay: tunnel closed  %s", pubURL)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(visitor net.Conn) {
				stream, err := sess.OpenStream()
				if err != nil {
					_ = visitor.Close()
					return
				}
				pipeConns(stream, visitor)
			}(conn)
		}
	}()

	for {
		if _, err := sess.AcceptStream(); err != nil {
			return
		}
	}
}

func (s *Server) serveVisitorEntry(w http.ResponseWriter, r *http.Request, entry *tunnelEntry) {
	if !s.checkVisitorAuth(w, r, entry) {
		return
	}

	sess := entry.session
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = "http"
			req.URL.Host = "tunnel" // ignored: the dialer returns a mux stream
			if req.Header.Get("X-Forwarded-Proto") == "" {
				proto := "https"
				if s.cfg.Dev {
					proto = "http"
				}
				req.Header.Set("X-Forwarded-Proto", proto)
			}
		},
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return sess.OpenStream()
			},
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "devnat: tunnel error: "+err.Error(), http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(w, r)
}

func (s *Server) handleLanding(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	httpCount := s.registry.count()
	tcpCount := s.tcpPool.count()
	fmt.Fprintf(w, "DevNAT relay online — %d active tunnel(s) (%d HTTP, %d TCP).\n",
		httpCount+tcpCount, httpCount, tcpCount)
}

// allowTLSName decides whether on-demand ACME certificate issuance is allowed
// for the given SNI hostname. Custom domains are permitted only when explicitly
// enabled (or granted in --tokens-file) and actively registered by an
// authenticated agent.
func (s *Server) allowTLSName(name string) error {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if n == s.domain || strings.HasSuffix(n, "."+s.domain) {
		return nil
	}
	if (s.cfg.AllowCustomDomains || s.users.hasCustomDomainOwner(n)) && s.registry.hasCustomDomain(n) {
		return nil
	}
	return fmt.Errorf("name %q not served by this relay", name)
}

func (s *Server) resolveExpiry(expiresSec int64) (time.Time, error) {
	if expiresSec < 0 {
		return time.Time{}, errors.New("expires_sec must be non-negative")
	}
	ttl := time.Duration(expiresSec) * time.Second
	if s.cfg.MaxTTL > 0 && (ttl == 0 || ttl > s.cfg.MaxTTL) {
		ttl = s.cfg.MaxTTL
	}
	if ttl == 0 {
		return time.Time{}, nil
	}
	return time.Now().Add(ttl).UTC(), nil
}

func (s *Server) publicURL(sub string) string {
	return s.publicHostURL(sub + "." + s.domain)
}

func (s *Server) publicHostURL(host string) string {
	scheme := "https"
	if s.cfg.Dev {
		scheme = "http"
	}
	hostport := host
	if _, port, err := net.SplitHostPort(s.cfg.Addr); err == nil && port != "" {
		if (s.cfg.Dev && port != "80") || (!s.cfg.Dev && port != "443") {
			hostport = host + ":" + port
		}
	}
	return fmt.Sprintf("%s://%s", scheme, hostport)
}

func (s *Server) subdomain(host string) string {
	host = strings.ToLower(host)
	if host == s.domain {
		return ""
	}
	suffix := "." + s.domain
	if strings.HasSuffix(host, suffix) {
		return strings.TrimSuffix(host, suffix)
	}
	return ""
}

func hostname(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func randomSub() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

var reservedSubs = map[string]struct{}{
	"www": {}, "tunnel": {}, "relay": {}, "api": {}, "admin": {}, "app": {},
}

func normalizeSub(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = out[:40]
	}
	if _, reserved := reservedSubs[out]; reserved {
		return ""
	}
	return out
}

func normalizeCustomDomain(raw, baseDomain string) (string, error) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if d == "" || len(d) > 253 {
		return "", fmt.Errorf("invalid custom domain: %q", raw)
	}
	if net.ParseIP(d) != nil {
		return "", fmt.Errorf("custom domain cannot be an IP address: %q", raw)
	}
	if baseDomain != "" && (d == baseDomain || strings.HasSuffix(d, "."+baseDomain)) {
		return "", fmt.Errorf("use --subdomain for names under %s", baseDomain)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("custom domain must be a valid FQDN: %q", raw)
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid custom domain label %q in %q", label, raw)
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return "", fmt.Errorf("invalid character in custom domain: %q", raw)
			}
		}
	}
	tld := labels[len(labels)-1]
	allDigits := true
	for _, r := range tld {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", fmt.Errorf("invalid TLD in custom domain: %q", raw)
	}
	return d, nil
}
