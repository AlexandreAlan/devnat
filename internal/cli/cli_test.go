package cli

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alexandrealan/devnat/internal/relay"
)

func TestNormalizeLocal(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"8080", "http://127.0.0.1:8080"},
		{"localhost:3000", "http://localhost:3000"},
		{"http://127.0.0.1:5000", "http://127.0.0.1:5000"},
		{"https://localhost:8443", "https://localhost:8443"},
	}
	for _, tc := range cases {
		got, err := normalizeLocal(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("normalizeLocal(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestNormalizeLocalTCP(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"5432", "127.0.0.1:5432", false},
		{":22", "127.0.0.1:22", false},
		{"localhost:6379", "localhost:6379", false},
		{"192.168.1.10:3306", "192.168.1.10:3306", false},
		{"0", "", true},
		{"70000", "", true},
		{"not-a-target", "", true},
	}
	for _, tc := range cases {
		got, err := normalizeLocalTCP(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("normalizeLocalTCP(%q) expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("normalizeLocalTCP(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestLoadUpConfigAndBuildRunners(t *testing.T) {
	t.Setenv("TEST_UP_TOKEN", "tok-up-123")
	t.Setenv("TEST_UP_PASS", "demo-pass")

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "devnat.yaml")
	yamlContent := `
relay: ws://127.0.0.1:8000
token: ${TEST_UP_TOKEN}
reconnect: false
tunnels:
  web:
    type: http
    local: 3000
    subdomain: web-demo
    password: ${TEST_UP_PASS}
    expires: 2h
    dashboard: 127.0.0.1:4040
  api:
    local: localhost:8000
    subdomain: api-demo
  db:
    type: tcp
    local: 5432
    expires: 1h
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg, err := loadUpConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadUpConfig: %v", err)
	}
	if cfg.Token != "tok-up-123" || cfg.Tunnels["web"].Password != "demo-pass" {
		t.Fatalf("env expansion failed: token=%q pass=%q", cfg.Token, cfg.Tunnels["web"].Password)
	}

	// Build all 3 runners.
	runners, err := buildUpRunners(cfg, nil)
	if err != nil || len(runners) != 3 {
		t.Fatalf("buildUpRunners(all) = (%d, %v), want (3, nil)", len(runners), err)
	}

	// Filter subset.
	sub, err := buildUpRunners(cfg, []string{"web", "db"})
	if err != nil || len(sub) != 2 {
		t.Fatalf("buildUpRunners(filter) = (%d, %v), want (2, nil)", len(sub), err)
	}

	// Unknown tunnel name in filter rejected.
	if _, err := buildUpRunners(cfg, []string{"missing"}); err == nil {
		t.Fatal("expected error for unknown tunnel filter")
	}

	// Duplicate dashboard address across two HTTP tunnels rejected.
	cfg.Tunnels["api"] = tunnelConfig{
		Type:      "http",
		Local:     "8000",
		Dashboard: "127.0.0.1:4040",
	}
	if _, err := buildUpRunners(cfg, nil); err == nil || !strings.Contains(err.Error(), "dashboard") {
		t.Fatalf("expected duplicate dashboard error, got %v", err)
	}
}

func TestRunAllTunnelsEndToEnd(t *testing.T) {
	httpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "up-http-ok")
	}))
	defer httpBackend.Close()

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer tcpLn.Close()

	relaySrv, err := relay.New(relay.Config{Domain: "devnat.test", Dev: true})
	if err != nil {
		t.Fatalf("relay.New: %v", err)
	}
	ts := httptest.NewServer(relaySrv)
	defer ts.Close()
	defer relaySrv.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")
	noReconnect := false
	cfg := upConfig{
		Relay:     wsURL,
		Reconnect: &noReconnect,
		Tunnels: map[string]tunnelConfig{
			"web": {
				Type:      "http",
				Local:     httpBackend.URL,
				Subdomain: "upweb",
				Expires:   "1s",
			},
			"db": {
				Type:    "tcp",
				Local:   tcpLn.Addr().String(),
				Expires: "1s",
			},
		},
	}

	runners, err := buildUpRunners(cfg, nil)
	if err != nil {
		t.Fatalf("buildUpRunners: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Both tunnels expire cleanly after 1s and runAllTunnels returns nil.
	if err := runAllTunnels(ctx, runners); err != nil {
		t.Fatalf("runAllTunnels returned error: %v", err)
	}
}
