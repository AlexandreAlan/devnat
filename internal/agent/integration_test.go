package agent_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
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

func TestPasswordRateLimitAndMaxTunnels(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()

	ts, wsURL := startTestRelay(t, relay.Config{
		Domain:          "devnat.test",
		Dev:             true,
		MaxTunnels:      1,
		AuthMaxFailures: 3,
		AuthWindow:      30 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan tunnel.RegisterResponse, 1)
	a1, err := agent.New(agent.Config{
		Relay:     wsURL,
		Local:     backend.URL,
		Subdomain: "rl",
		Password:  "correct-horse",
		OnReady:   func(r tunnel.RegisterResponse) { ready <- r },
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- a1.Run(ctx) }()
	<-ready

	// 1. Second tunnel must be rejected by MaxTunnels=1.
	a2, err := agent.New(agent.Config{
		Relay:     wsURL,
		Local:     backend.URL,
		Subdomain: "second",
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	if err := a2.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "limit reached") {
		t.Fatalf("expected tunnel limit reached error, got: %v", err)
	}

	// 2. Three failed password attempts return 401, fourth returns 429 + Retry-After.
	for i := range 3 {
		resp := doSubdomainReq(t, ts, http.MethodGet, "rl", "/", nil, func(r *http.Request) {
			r.SetBasicAuth("", "wrong")
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got status %d, want 401", i+1, resp.StatusCode)
		}
	}

	resp := doSubdomainReq(t, ts, http.MethodGet, "rl", "/", nil, func(r *http.Request) {
		r.SetBasicAuth("", "correct-horse")
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got status=%d retry=%q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}

	cancel()
	<-errCh
}

func TestInspectorHeadersBodyReplayAndClear(t *testing.T) {
	var hits atomic.Int32
	var lastAuth, lastSig, lastBody string
	var mu sync.Mutex

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastAuth = r.Header.Get("Authorization")
		lastSig = r.Header.Get("X-Hub-Signature")
		lastBody = string(b)
		mu.Unlock()
		n := hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "sid=topsecret")
		fmt.Fprintf(w, `{"hit":%d}`, n)
	}))
	defer backend.Close()

	ts, wsURL := startTestRelay(t, relay.Config{
		Domain: "devnat.test",
		Dev:    true,
	})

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
		Subdomain: "hook",
		Dashboard: dashAddr,
		OnReady:   func(r tunnel.RegisterResponse) { ready <- r },
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- a.Run(ctx) }()
	<-ready

	// Send webhook POST through the tunnel.
	payload := `{"event":"message.created","from":"5585999999999"}`
	resp := doSubdomainReq(t, ts, http.MethodPost, "hook", "/webhook?src=wa", strings.NewReader(payload), func(r *http.Request) {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer supersecret")
		r.Header.Set("X-Hub-Signature", "sha256=deadbeef")
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("webhook status = %d, want 200", resp.StatusCode)
	}

	// Wait for dashboard to serve summaries.
	var list []struct {
		ID       uint64 `json:"id"`
		Path     string `json:"path"`
		Replayed bool   `json:"replayed"`
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r, err := http.Get("http://" + dashAddr + "/api/requests")
		if err == nil {
			_ = json.NewDecoder(r.Body).Decode(&list)
			r.Body.Close()
			if len(list) > 0 {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(list) != 1 || list[0].Path != "/webhook?src=wa" {
		t.Fatalf("unexpected summaries: %+v", list)
	}

	// Fetch detail record and check body capture + header redaction.
	detResp, err := http.Get(fmt.Sprintf("http://%s/api/requests/%d", dashAddr, list[0].ID))
	if err != nil {
		t.Fatalf("GET detail: %v", err)
	}
	var detail struct {
		ReqHeaders  map[string][]string `json:"reqHeaders"`
		ReqBody     string              `json:"reqBody"`
		RespHeaders map[string][]string `json:"respHeaders"`
		RespBody    string              `json:"respBody"`
	}
	_ = json.NewDecoder(detResp.Body).Decode(&detail)
	detResp.Body.Close()

	if detail.ReqBody != payload {
		t.Fatalf("ReqBody = %q, want %q", detail.ReqBody, payload)
	}
	if detail.RespBody != `{"hit":1}` {
		t.Fatalf("RespBody = %q, want %q", detail.RespBody, `{"hit":1}`)
	}
	if got := detail.ReqHeaders["Authorization"]; len(got) != 1 || got[0] != "[redacted]" {
		t.Fatalf("expected Authorization redacted, got %v", got)
	}
	if got := detail.RespHeaders["Set-Cookie"]; len(got) != 1 || got[0] != "[redacted]" {
		t.Fatalf("expected Set-Cookie redacted, got %v", got)
	}
	if got := detail.ReqHeaders["X-Hub-Signature"]; len(got) != 1 || got[0] != "sha256=deadbeef" {
		t.Fatalf("expected X-Hub-Signature preserved, got %v", got)
	}

	// Replay the webhook locally and verify exact raw headers & body arrive at backend.
	repResp, err := http.Post(fmt.Sprintf("http://%s/api/requests/%d/replay", dashAddr, list[0].ID), "", nil)
	if err != nil {
		t.Fatalf("POST replay: %v", err)
	}
	var replayed struct {
		ID       uint64 `json:"id"`
		Status   int    `json:"status"`
		RespBody string `json:"respBody"`
		Replayed bool   `json:"replayed"`
	}
	_ = json.NewDecoder(repResp.Body).Decode(&replayed)
	repResp.Body.Close()

	if repResp.StatusCode != http.StatusOK || !replayed.Replayed || replayed.RespBody != `{"hit":2}` {
		t.Fatalf("unexpected replay response: status=%d rec=%+v", repResp.StatusCode, replayed)
	}
	mu.Lock()
	if lastAuth != "Bearer supersecret" || lastSig != "sha256=deadbeef" || lastBody != payload {
		t.Fatalf("replay lost raw headers/body: auth=%q sig=%q body=%q", lastAuth, lastSig, lastBody)
	}
	mu.Unlock()

	// Clear inspector via DELETE /api/requests.
	delReq, _ := http.NewRequest(http.MethodDelete, "http://"+dashAddr+"/api/requests", nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /api/requests: %v", err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status = %d, want 204", delResp.StatusCode)
	}

	afterResp, err := http.Get("http://" + dashAddr + "/api/requests")
	if err != nil {
		t.Fatalf("GET after clear: %v", err)
	}
	var after []any
	_ = json.NewDecoder(afterResp.Body).Decode(&after)
	afterResp.Body.Close()
	if len(after) != 0 {
		t.Fatalf("expected 0 requests after clear, got %d", len(after))
	}

	cancel()
	<-errCh
}

func TestAutoReconnectPreservesSubdomain(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "reconnected-ok")
	}))
	defer backend.Close()

	// Helper to start a relay bound to a specific TCP address.
	startOn := func(addr string) (*relay.Server, *http.Server, string) {
		srv, err := relay.New(relay.Config{Domain: "devnat.test", Dev: true})
		if err != nil {
			t.Fatalf("relay.New: %v", err)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("listen %s: %v", addr, err)
		}
		hs := &http.Server{Handler: srv}
		go func() { _ = hs.Serve(ln) }()
		return srv, hs, ln.Addr().String()
	}

	relay1Srv, relay1, relayAddr := startOn("127.0.0.1:0")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan tunnel.RegisterResponse, 4)
	a, err := agent.New(agent.Config{
		Relay:             "ws://" + relayAddr,
		Local:             backend.URL,
		Reconnect:         true,
		ReconnectMinDelay: 30 * time.Millisecond,
		ReconnectMaxDelay: 100 * time.Millisecond,
		OnReady:           func(r tunnel.RegisterResponse) { readyCh <- r },
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- a.Run(ctx) }()

	// First connection gets a random subdomain.
	first := <-readyCh
	if first.Subdomain == "" {
		t.Fatal("expected non-empty random subdomain")
	}

	// Simulate relay restart by closing both active sessions and listener.
	relay1Srv.Close()
	_ = relay1.Close()

	// Start relay #2 on the exact same address.
	relay2Srv, relay2, _ := startOn(relayAddr)
	defer relay2Srv.Close()
	defer relay2.Close()

	// Agent should automatically reconnect and reclaim the exact same subdomain.
	var second tunnel.RegisterResponse
	select {
	case second = <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for agent auto-reconnect")
	}
	if second.Subdomain != first.Subdomain {
		t.Fatalf("reconnected subdomain = %q, want %q", second.Subdomain, first.Subdomain)
	}

	// Traffic flows cleanly over the reconnected tunnel.
	req, _ := http.NewRequest(http.MethodGet, "http://"+relayAddr+"/", nil)
	req.Host = second.Subdomain + ".devnat.test"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request after reconnect: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "reconnected-ok" {
		t.Fatalf("after reconnect got status=%d body=%q", resp.StatusCode, string(body))
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("agent exit error: %v", err)
	}
}

func TestCustomDomainEndToEnd(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello-custom-domain")
	}))
	defer backend.Close()

	// 1. Non-dev relay with AllowCustomDomains=false rejects custom domain.
	_, disabledWS := startTestRelay(t, relay.Config{
		Domain: "relay.example.com",
		Token:  "tok",
		Dev:    false,
	})
	disAgent, err := agent.New(agent.Config{
		Relay:        disabledWS,
		Local:        backend.URL,
		Token:        "tok",
		CustomDomain: "demo.client.com",
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	if err := disAgent.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected custom domains disabled error, got: %v", err)
	}

	// 2. Relay with AllowCustomDomains=true routes custom domain + enforces password gate.
	ts, wsURL := startTestRelay(t, relay.Config{
		Domain:             "relay.example.com",
		Token:              "tok",
		AllowCustomDomains: true,
		Dev:                false,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan tunnel.RegisterResponse, 1)
	a, err := agent.New(agent.Config{
		Relay:        wsURL,
		Local:        backend.URL,
		Token:        "tok",
		CustomDomain: "Demo.Cliente.com.br",
		Password:     "vip123",
		OnReady:      func(r tunnel.RegisterResponse) { ready <- r },
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- a.Run(ctx) }()

	reg := <-ready
	if reg.CustomDomain != "demo.cliente.com.br" || reg.URL != "https://demo.cliente.com.br" {
		t.Fatalf("unexpected register response: %+v", reg)
	}

	// Duplicate agent claiming same custom domain must be rejected.
	dupAgent, err := agent.New(agent.Config{
		Relay:        wsURL,
		Local:        backend.URL,
		Token:        "tok",
		CustomDomain: "demo.cliente.com.br",
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	if err := dupAgent.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("expected custom domain in use error, got: %v", err)
	}

	// Unauthenticated request to custom domain -> 401.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/app", nil)
	req.Host = "demo.cliente.com.br"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do unauth: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on protected custom domain, got %d", resp.StatusCode)
	}

	// Authenticated request -> 200.
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/app", nil)
	req2.Host = "demo.cliente.com.br"
	req2.SetBasicAuth("", "vip123")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("Do auth: %v", err)
	}
	body, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body) != "hello-custom-domain" {
		t.Fatalf("got status=%d body=%q", resp2.StatusCode, string(body))
	}

	// Close agent -> subsequent request returns 404.
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("agent exit error: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r, err := http.NewRequest(http.MethodGet, ts.URL+"/app", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		r.Host = "demo.cliente.com.br"
		res, err := http.DefaultClient.Do(r)
		if err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusNotFound {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("expected 404 after custom domain tunnel closed")
}

func TestMultiUserRegistryEndToEnd(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "multi-user-ok")
	}))
	defer backend.Close()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer tcpLn.Close()

	f := false
	tr := true
	_, wsURL := startTestRelay(t, relay.Config{
		Domain: "relay.example.com",
		Dev:    true,
		Users: []relay.UserConfig{
			{
				Name:          "xande",
				Token:         "tok-xande",
				Subdomains:    []string{"dtalk"},
				CustomDomains: []string{"demo.davs.com.br"},
				AllowRandom:   &tr,
				AllowTCP:      &tr,
				MaxTunnels:    2,
			},
			{
				Name:        "guest",
				Token:       "tok-guest",
				Subdomains:  []string{"guest"},
				AllowRandom: &f,
				AllowTCP:    &f,
				MaxTunnels:  1,
			},
		},
	})

	// 1. Unknown token is rejected.
	bad, _ := agent.New(agent.Config{Relay: wsURL, Local: backend.URL, Token: "unknown"})
	if err := bad.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "invalid token") {
		t.Fatalf("expected invalid token, got: %v", err)
	}

	// 2. Guest cannot steal xande's reserved subdomain.
	steal, _ := agent.New(agent.Config{Relay: wsURL, Local: backend.URL, Token: "tok-guest", Subdomain: "dtalk"})
	if err := steal.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "reserved for another user") {
		t.Fatalf("expected reserved error, got: %v", err)
	}

	// 3. Guest cannot open random subdomain (allow_random=false).
	randGuest, _ := agent.New(agent.Config{Relay: wsURL, Local: backend.URL, Token: "tok-guest"})
	if err := randGuest.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "reserved subdomains") {
		t.Fatalf("expected allow_random rejection, got: %v", err)
	}

	// 4. Guest cannot open TCP tunnel (allow_tcp=false).
	tcpGuest, _ := agent.NewTCP(agent.TCPConfig{Relay: wsURL, Local: tcpLn.Addr().String(), Token: "tok-guest"})
	if err := tcpGuest.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "TCP tunnels are not permitted") {
		t.Fatalf("expected TCP permission rejection, got: %v", err)
	}

	// 5. Xande opens 2 tunnels (reserved subdomain + reserved custom domain) -> succeeds; 3rd hits MaxTunnels=2.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r1 := make(chan tunnel.RegisterResponse, 1)
	x1, _ := agent.New(agent.Config{
		Relay:     wsURL,
		Local:     backend.URL,
		Token:     "tok-xande",
		Subdomain: "dtalk",
		OnReady:   func(r tunnel.RegisterResponse) { r1 <- r },
	})
	e1 := make(chan error, 1)
	go func() { e1 <- x1.Run(ctx) }()
	<-r1

	r2 := make(chan tunnel.RegisterResponse, 1)
	x2, _ := agent.New(agent.Config{
		Relay:        wsURL,
		Local:        backend.URL,
		Token:        "tok-xande",
		CustomDomain: "demo.davs.com.br",
		OnReady:      func(r tunnel.RegisterResponse) { r2 <- r },
	})
	e2 := make(chan error, 1)
	go func() { e2 <- x2.Run(ctx) }()
	<-r2

	x3, _ := agent.New(agent.Config{
		Relay: wsURL,
		Local: backend.URL,
		Token: "tok-xande",
	})
	if err := x3.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "user tunnel limit reached") {
		t.Fatalf("expected user tunnel limit reached, got: %v", err)
	}

	cancel()
	<-e1
	<-e2
}




