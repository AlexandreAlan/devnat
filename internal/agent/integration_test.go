package agent_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexandrealan/devnat/internal/agent"
	"github.com/alexandrealan/devnat/internal/relay"
	"github.com/alexandrealan/devnat/internal/tunnel"
)

func startTestRelay(t *testing.T, cfg relay.Config) (*httptest.Server, string) {
	t.Helper()
	if cfg.Domain == "" {
		cfg.Domain = "devnat.test"
	}
	srv, err := relay.New(cfg)
	if err != nil {
		t.Fatalf("relay.New: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")
	return ts, wsURL
}

func doSubdomainReq(t *testing.T, ts *httptest.Server, method, sub, path string, body io.Reader, customize func(*http.Request)) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = sub + ".devnat.test"
	if customize != nil {
		customize(req)
	}
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	return resp
}

func TestHTTPTunnelEndToEndAndAuth(t *testing.T) {
	// Local backend service to expose.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			w.Header().Set("X-Got-Cookie", r.Header.Get("Cookie"))
			w.Header().Set("X-Backend", "ok")
			fmt.Fprintf(w, "hello %s", r.URL.Query().Get("name"))
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			fl, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flusher", http.StatusInternalServerError)
				return
			}
			fmt.Fprint(w, "data: chunk1\n\n")
			fl.Flush()
			fmt.Fprint(w, "data: chunk2\n\n")
			fl.Flush()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	ts, wsURL := startTestRelay(t, relay.Config{
		Domain: "devnat.test",
		Token:  "super-secret-token",
		Dev:    true,
	})

	// 1. Wrong relay token must be rejected.
	badAgent, err := agent.New(agent.Config{
		Relay: wsURL,
		Local: backend.URL,
		Token: "wrong-token",
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	if err := badAgent.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "invalid token") {
		t.Fatalf("expected invalid token error, got: %v", err)
	}

	// 2. Reserved subdomain must be explicitly rejected (no silent random fallback).
	reservedAgent, err := agent.New(agent.Config{
		Relay:     wsURL,
		Local:     backend.URL,
		Token:     "super-secret-token",
		Subdomain: "api",
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	if err := reservedAgent.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected reserved subdomain error, got: %v", err)
	}

	// 3. Valid HTTP tunnel with SSE & normal request forwarding.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan tunnel.RegisterResponse, 1)
	a, err := agent.New(agent.Config{
		Relay:     wsURL,
		Local:     backend.URL,
		Token:     "super-secret-token",
		Subdomain: "demo",
		OnReady:   func(r tunnel.RegisterResponse) { ready <- r },
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- a.Run(ctx) }()

	reg := <-ready
	if reg.Subdomain != "demo" {
		t.Fatalf("subdomain = %q, want demo", reg.Subdomain)
	}

	// Regular GET request through tunnel.
	resp := doSubdomainReq(t, ts, http.MethodGet, "demo", "/echo?name=xande", nil, nil)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello xande" || resp.Header.Get("X-Backend") != "ok" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}

	// Streaming SSE response through statusWriter (tests Unwrap/Flusher).
	sseResp := doSubdomainReq(t, ts, http.MethodGet, "demo", "/sse", nil, nil)
	sseBody, _ := io.ReadAll(sseResp.Body)
	sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(string(sseBody), "data: chunk1") || !strings.Contains(string(sseBody), "data: chunk2") {
		t.Fatalf("unexpected SSE response: status=%d body=%q", sseResp.StatusCode, string(sseBody))
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("agent exited with error: %v", err)
	}
}

func TestHTTPTunnelPasswordGate(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Forwarded-Cookie", r.Header.Get("Cookie"))
		fmt.Fprint(w, "secret-app-content")
	}))
	defer backend.Close()

	ts, wsURL := startTestRelay(t, relay.Config{
		Domain: "devnat.test",
		Dev:    true,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan tunnel.RegisterResponse, 1)
	a, err := agent.New(agent.Config{
		Relay:     wsURL,
		Local:     backend.URL,
		Subdomain: "priv",
		Password:  "client-demo-123",
		OnReady:   func(r tunnel.RegisterResponse) { ready <- r },
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- a.Run(ctx) }()
	<-ready

	// 1. Non-browser unauthenticated request -> 401 + WWW-Authenticate.
	resp := doSubdomainReq(t, ts, http.MethodGet, "priv", "/app", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("expected 401 Basic challenge, got status=%d header=%q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}

	// 2. HTTP Basic Auth with correct password -> 200.
	resp = doSubdomainReq(t, ts, http.MethodGet, "priv", "/app", nil, func(r *http.Request) {
		r.SetBasicAuth("", "client-demo-123")
	})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "secret-app-content" {
		t.Fatalf("basic auth failed: status=%d body=%q", resp.StatusCode, string(body))
	}

	// 3. Browser request (Accept: text/html) -> 401 HTML password form.
	resp = doSubdomainReq(t, ts, http.MethodGet, "priv", "/app?tab=1", nil, func(r *http.Request) {
		r.Header.Set("Accept", "text/html")
	})
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), `action="/_devnat/auth"`) {
		t.Fatalf("expected HTML auth form, got status=%d", resp.StatusCode)
	}

	// 4. Wrong password POST -> 401 with error message.
	form := url.Values{"password": {"wrong"}, "next": {"/app"}}
	resp = doSubdomainReq(t, ts, http.MethodPost, "priv", "/_devnat/auth", strings.NewReader(form.Encode()), func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	})
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "Incorrect password") {
		t.Fatalf("expected 401 Incorrect password, got status=%d", resp.StatusCode)
	}

	// 5. Correct password POST with malicious next=//evil.com -> 303 to "/" + HttpOnly cookie.
	form = url.Values{"password": {"client-demo-123"}, "next": {"//evil.com/phish"}}
	resp = doSubdomainReq(t, ts, http.MethodPost, "priv", "/_devnat/auth", strings.NewReader(form.Encode()), func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("expected 303 -> /, got status=%d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	cookies := resp.Cookies()
	if len(cookies) == 0 || cookies[0].Name != "_devnat_auth" || !cookies[0].HttpOnly {
		t.Fatalf("expected HttpOnly _devnat_auth cookie, got %+v", cookies)
	}
	authCookie := cookies[0]

	// 6. Follow-up browser request with auth cookie + app cookie -> 200, internal cookie stripped.
	resp = doSubdomainReq(t, ts, http.MethodGet, "priv", "/app", nil, func(r *http.Request) {
		r.AddCookie(authCookie)
		r.AddCookie(&http.Cookie{Name: "app_session", Value: "xyz"})
	})
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "secret-app-content" {
		t.Fatalf("cookie auth failed: status=%d body=%q", resp.StatusCode, string(body))
	}
	if gotCookie := resp.Header.Get("X-Forwarded-Cookie"); gotCookie != "app_session=xyz" {
		t.Fatalf("expected _devnat_auth stripped, backend got Cookie=%q", gotCookie)
	}

	cancel()
	<-errCh
}

func TestHTTPTunnelExpiry(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "alive")
	}))
	defer backend.Close()

	ts, wsURL := startTestRelay(t, relay.Config{
		Domain: "devnat.test",
		Dev:    true,
	})

	ready := make(chan tunnel.RegisterResponse, 1)
	a, err := agent.New(agent.Config{
		Relay:     wsURL,
		Local:     backend.URL,
		Subdomain: "temp",
		Expires:   time.Second,
		OnReady:   func(r tunnel.RegisterResponse) { ready <- r },
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- a.Run(context.Background()) }()

	reg := <-ready
	if reg.ExpiresAt == nil {
		t.Fatal("expected non-nil ExpiresAt in register response")
	}

	// Works immediately before expiry.
	resp := doSubdomainReq(t, ts, http.MethodGet, "temp", "/", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 before expiry, got %d", resp.StatusCode)
	}

	// Wait for clean auto-expiry.
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected clean nil exit on expiry, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for tunnel to expire")
	}

	// Subsequent request must return 404.
	resp = doSubdomainReq(t, ts, http.MethodGet, "temp", "/", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after expiry, got %d", resp.StatusCode)
	}
}

func TestTCPTunnelEndToEndAndExpiry(t *testing.T) {
	// Local TCP echo server (line-based).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()

	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc := bufio.NewScanner(conn)
				for sc.Scan() {
					_, _ = fmt.Fprintf(conn, "echo:%s\n", sc.Text())
				}
			}(c)
		}
	}()

	// 1. Non-dev relay with empty TCPPorts must reject TCP tunnels.
	_, prodWS := startTestRelay(t, relay.Config{
		Domain: "devnat.test",
		Dev:    false,
	})
	rejectedAgent, err := agent.NewTCP(agent.TCPConfig{
		Relay: prodWS,
		Local: echoLn.Addr().String(),
	})
	if err != nil {
		t.Fatalf("NewTCP: %v", err)
	}
	if err := rejectedAgent.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected TCP disabled error, got: %v", err)
	}

	// 2. Dev relay allows raw TCP tunnel with concurrent clients.
	_, devWS := startTestRelay(t, relay.Config{
		Domain: "127.0.0.1",
		Dev:    true,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan tunnel.RegisterResponse, 1)
	tcpAgent, err := agent.NewTCP(agent.TCPConfig{
		Relay:   devWS,
		Local:   echoLn.Addr().String(),
		OnReady: func(r tunnel.RegisterResponse) { ready <- r },
	})
	if err != nil {
		t.Fatalf("NewTCP: %v", err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- tcpAgent.Run(ctx) }()

	reg := <-ready
	if reg.Mode != tunnel.ModeTCP || reg.Port <= 0 {
		t.Fatalf("unexpected TCP register response: %+v", reg)
	}

	// Open 5 concurrent TCP connections through the single WebSocket/smux tunnel.
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", reg.Port), 3*time.Second)
			if err != nil {
				t.Errorf("dial #%d: %v", id, err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

			msg := fmt.Sprintf("ping-%d", id)
			if _, err := fmt.Fprintf(conn, "%s\n", msg); err != nil {
				t.Errorf("write #%d: %v", id, err)
				return
			}
			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil {
				t.Errorf("read #%d: %v", id, err)
				return
			}
			if strings.TrimSpace(line) != "echo:"+msg {
				t.Errorf("got %q, want %q", line, "echo:"+msg)
			}
		}(i)
	}
	wg.Wait()

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("TCPAgent exited with error: %v", err)
	}

	// 3. Expiring TCP tunnel auto-closes cleanly.
	expReady := make(chan tunnel.RegisterResponse, 1)
	expAgent, err := agent.NewTCP(agent.TCPConfig{
		Relay:   devWS,
		Local:   echoLn.Addr().String(),
		Expires: time.Second,
		OnReady: func(r tunnel.RegisterResponse) { expReady <- r },
	})
	if err != nil {
		t.Fatalf("NewTCP: %v", err)
	}
	expErrCh := make(chan error, 1)
	go func() { expErrCh <- expAgent.Run(context.Background()) }()
	<-expReady

	select {
	case err := <-expErrCh:
		if err != nil {
			t.Fatalf("expected nil on TCP expiry, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for TCP tunnel expiry")
	}
}

func TestDashboardMetaAndInspector(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, "created")
	}))
	defer backend.Close()

	ts, wsURL := startTestRelay(t, relay.Config{
		Domain: "devnat.test",
		Dev:    true,
	})

	// Pick a free local port for the dashboard.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	dashAddr := ln.Addr().String()
	ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan tunnel.RegisterResponse, 1)
	a, err := agent.New(agent.Config{
		Relay:     wsURL,
		Local:     backend.URL,
		Subdomain: "dash",
		Password:  "pw",
		Expires:   5 * time.Minute,
		Dashboard: dashAddr,
		OnReady:   func(r tunnel.RegisterResponse) { ready <- r },
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- a.Run(ctx) }()
	<-ready

	// Send one authorized request through the tunnel.
	resp := doSubdomainReq(t, ts, http.MethodPost, "dash", "/items", nil, func(r *http.Request) {
		r.SetBasicAuth("", "pw")
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}

	// Poll dashboard briefly until ready.
	var metaBody string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r, err := http.Get("http://" + dashAddr + "/api/meta")
		if err == nil {
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			metaBody = string(b)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(metaBody, `"protected":true`) || !strings.Contains(metaBody, `"expiresAt"`) || !strings.Contains(metaBody, "dash.devnat.test") {
		t.Fatalf("unexpected /api/meta payload: %s", metaBody)
	}

	reqResp, err := http.Get("http://" + dashAddr + "/api/requests")
	if err != nil {
		t.Fatalf("GET /api/requests: %v", err)
	}
	reqBody, _ := io.ReadAll(reqResp.Body)
	reqResp.Body.Close()
	if !strings.Contains(string(reqBody), `"/items"`) || !strings.Contains(string(reqBody), `"status":201`) {
		t.Fatalf("unexpected /api/requests payload: %s", string(reqBody))
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("agent exit error: %v", err)
	}
}

