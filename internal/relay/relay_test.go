package relay

import (
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestNormalizeSub(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"demo", "demo"},
		{"  Acme-Demo  ", "acme-demo"},
		{"foo_bar!123", "foobar123"},
		{"---trim---", "trim"},
		{"api", ""},    // reserved
		{"admin", ""},  // reserved
		{"tunnel", ""}, // reserved
		{"www", ""},    // reserved
		{"", ""},
		{"---", ""},
	}
	for _, tc := range cases {
		if got := normalizeSub(tc.in); got != tc.want {
			t.Errorf("normalizeSub(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSubdomainLookupCaseInsensitive(t *testing.T) {
	srv, err := New(Config{Domain: "Example.COM", Dev: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := srv.subdomain("DEMO.EXAMPLE.COM"); got != "demo" {
		t.Fatalf("got %q, want %q", got, "demo")
	}
	if got := srv.subdomain("example.com"); got != "" {
		t.Fatalf("apex got %q, want empty", got)
	}
	if got := srv.subdomain("other.net"); got != "" {
		t.Fatalf("foreign host got %q, want empty", got)
	}
}

func TestSanitizeNext(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "/"},
		{"/dashboard?a=1", "/dashboard?a=1"},
		{"//evil.com", "/"},
		{`/\evil.com`, "/"},
		{"https://evil.com", "/"},
		{"/foo\r\nbar", "/"},
		{authPath, "/"},
	}
	for _, tc := range cases {
		if got := sanitizeNext(tc.in); got != tc.want {
			t.Errorf("sanitizeNext(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestStripAuthCookie(t *testing.T) {
	req := httptest.NewRequest("GET", "http://demo.localhost/", nil)
	req.Header.Set("Cookie", "session=abc; _devnat_auth=deadbeef; theme=dark")
	stripAuthCookie(req)
	got := req.Header.Get("Cookie")
	if got != "session=abc; theme=dark" {
		t.Fatalf("Cookie = %q, want %q", got, "session=abc; theme=dark")
	}

	req2 := httptest.NewRequest("GET", "http://demo.localhost/", nil)
	req2.Header.Set("Cookie", "_devnat_auth=deadbeef")
	stripAuthCookie(req2)
	if got := req2.Header.Get("Cookie"); got != "" {
		t.Fatalf("Cookie = %q, want empty", got)
	}
}

func TestParsePortRange(t *testing.T) {
	lo, hi, err := parsePortRange("10000-10100")
	if err != nil || lo != 10000 || hi != 10100 {
		t.Fatalf("got (%d,%d,%v), want (10000,10100,nil)", lo, hi, err)
	}
	lo, hi, err = parsePortRange("2222")
	if err != nil || lo != 2222 || hi != 2222 {
		t.Fatalf("got (%d,%d,%v), want (2222,2222,nil)", lo, hi, err)
	}
	for _, bad := range []string{"0-10", "100-50", "abc", "1-70000", "1-2-3"} {
		if _, _, err := parsePortRange(bad); err == nil {
			t.Errorf("parsePortRange(%q) expected error, got nil", bad)
		}
	}
}

func TestTCPPoolProdDisabledVsDevEphemeral(t *testing.T) {
	pool, err := newTCPPool("")
	if err != nil {
		t.Fatalf("newTCPPool: %v", err)
	}
	if _, _, err := pool.listen(0, "", false); err == nil {
		t.Fatal("expected error when TCP disabled in prod mode")
	}
	ln, port, err := pool.listen(0, "", true)
	if err != nil {
		t.Fatalf("dev listen failed: %v", err)
	}
	defer ln.Close()
	defer pool.release(port)
	if port <= 0 || pool.count() != 1 {
		t.Fatalf("unexpected port=%d count=%d", port, pool.count())
	}
}

func TestResolveExpiryMaxTTLCap(t *testing.T) {
	srv, err := New(Config{Domain: "localhost", Dev: true, MaxTTL: 10 * time.Minute})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Agent asks for unlimited (0) -> relay caps at MaxTTL.
	exp, err := srv.resolveExpiry(0)
	if err != nil {
		t.Fatalf("resolveExpiry(0): %v", err)
	}
	rem := time.Until(exp)
	if rem < 9*time.Minute || rem > 11*time.Minute {
		t.Fatalf("expected ~10m expiry, got %v", rem)
	}

	// Agent asks for 1h -> capped at 10m.
	exp, err = srv.resolveExpiry(3600)
	if err != nil {
		t.Fatalf("resolveExpiry(3600): %v", err)
	}
	if time.Until(exp) > 11*time.Minute {
		t.Fatalf("expected cap at 10m, got %v", time.Until(exp))
	}

	// Negative rejected.
	if _, err := srv.resolveExpiry(-5); err == nil {
		t.Fatal("expected error for negative expires_sec")
	}
}

func TestAuthLimiterWindowAndReset(t *testing.T) {
	lim := newAuthLimiter(2, 80*time.Millisecond)
	key := "demo|127.0.0.1"

	if ok, _ := lim.allow(key); !ok {
		t.Fatal("initial attempt should be allowed")
	}
	lim.recordFailure(key)
	if ok, _ := lim.allow(key); !ok {
		t.Fatal("attempt 2 should be allowed")
	}
	lim.recordFailure(key)
	if ok, wait := lim.allow(key); ok || wait <= 0 {
		t.Fatalf("expected block after 2 failures, got ok=%v wait=%v", ok, wait)
	}

	// Reset clears failures immediately.
	lim.reset(key)
	if ok, _ := lim.allow(key); !ok {
		t.Fatal("expected allow after reset")
	}

	// Window expiry clears failures automatically.
	lim.recordFailure(key)
	lim.recordFailure(key)
	if ok, _ := lim.allow(key); ok {
		t.Fatal("expected block before window expires")
	}
	time.Sleep(100 * time.Millisecond)
	if ok, _ := lim.allow(key); !ok {
		t.Fatal("expected allow after window expiry")
	}
}

func TestNormalizeCustomDomain(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"demo.client.com", "demo.client.com"},
		{"  APP.Cliente-01.com.br. ", "app.cliente-01.com.br"},
	}
	for _, tc := range valid {
		got, err := normalizeCustomDomain(tc.in, "relay.example.com")
		if err != nil || got != tc.want {
			t.Errorf("normalizeCustomDomain(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"",
		"localhost",
		"127.0.0.1",
		"2001:db8::1",
		"-bad.example.com",
		"bad-.example.com",
		"bad_char.example.com",
		"foo.123",
		"relay.example.com",
		"sub.relay.example.com",
	}
	for _, bad := range invalid {
		if got, err := normalizeCustomDomain(bad, "relay.example.com"); err == nil {
			t.Errorf("normalizeCustomDomain(%q) expected error, got %q", bad, got)
		}
	}
}

func TestAllowCustomDomainsRequiresTokenInProd(t *testing.T) {
	if _, err := New(Config{
		Domain:             "relay.example.com",
		AllowCustomDomains: true,
		Dev:                false,
	}); err == nil {
		t.Fatal("expected error when AllowCustomDomains=true without Token in prod")
	}
}

func TestAllowTLSNameOnDemandGuard(t *testing.T) {
	srv, err := New(Config{
		Domain:             "relay.example.com",
		Token:              "secret",
		AllowCustomDomains: true,
		Dev:                false,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Base domain and its subdomains always allowed.
	if err := srv.allowTLSName("relay.example.com"); err != nil {
		t.Fatalf("apex rejected: %v", err)
	}
	if err := srv.allowTLSName("demo.relay.example.com"); err != nil {
		t.Fatalf("subdomain rejected: %v", err)
	}

	// Unregistered external domain must be rejected (prevents ACME abuse).
	if err := srv.allowTLSName("demo.client.com"); err == nil {
		t.Fatal("expected unregistered custom domain to be rejected")
	}

	// Once reserved by an authenticated agent, ACME issuance is allowed.
	if !srv.registry.reserveCustom("demo.client.com", "admin", "", time.Time{}) {
		t.Fatal("reserveCustom failed")
	}
	if err := srv.allowTLSName("DEMO.CLIENT.COM."); err != nil {
		t.Fatalf("registered custom domain rejected: %v", err)
	}

	// After tunnel closes, ACME issuance is rejected again.
	srv.registry.removeCustom("demo.client.com")
	if err := srv.allowTLSName("demo.client.com"); err == nil {
		t.Fatal("expected removed custom domain to be rejected")
	}
}

func TestUserRegistryFileAndValidation(t *testing.T) {
	t.Setenv("TEST_XANDE_TOKEN", "tok-xande-secret")
	dir := t.TempDir()
	path := dir + "/tokens.yaml"
	content := `
users:
  - name: xande
    token: ${TEST_XANDE_TOKEN}
    subdomains: ["dtalk", "erp"]
    custom_domains: ["demo.davs.com.br"]
    max_tunnels: 5
  - name: guest
    token: tok-guest
    subdomains: ["guest"]
    allow_random: false
    allow_tcp: false
    max_tunnels: 1
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	ur, err := loadUsersFile(path, "relay.example.com")
	if err != nil {
		t.Fatalf("loadUsersFile: %v", err)
	}

	xande, ok := ur.authenticate("tok-xande-secret")
	if !ok || xande.name != "xande" {
		t.Fatalf("failed to auth xande: ok=%v", ok)
	}
	guest, ok := ur.authenticate("tok-guest")
	if !ok || guest.name != "guest" {
		t.Fatalf("failed to auth guest: ok=%v", ok)
	}
	if _, ok := ur.authenticate("invalid"); ok {
		t.Fatal("invalid token must not authenticate")
	}

	// Ownership & policy enforcement.
	if err := ur.canUseSubdomain(guest, "dtalk"); err == nil {
		t.Fatal("guest must not use xande's reserved subdomain")
	}
	if err := ur.canUseSubdomain(xande, "dtalk"); err != nil {
		t.Fatalf("xande should use own subdomain: %v", err)
	}
	if err := ur.canUseRandomSubdomain(guest); err == nil {
		t.Fatal("guest with allow_random=false must not use random subdomain")
	}
	if err := ur.canUseTCP(guest); err == nil {
		t.Fatal("guest with allow_tcp=false must not use TCP")
	}
	if err := ur.canUseTCP(xande); err != nil {
		t.Fatalf("xande should use TCP: %v", err)
	}

	// Conflicting subdomain ownership across two users must fail validation.
	if _, err := newUserRegistry([]UserConfig{
		{Name: "a", Token: "t1", Subdomains: []string{"shared"}},
		{Name: "b", Token: "t2", Subdomains: []string{"shared"}},
	}, "relay.example.com"); err == nil {
		t.Fatal("expected duplicate reserved subdomain error")
	}
}



