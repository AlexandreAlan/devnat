package relay

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	authCookieName = "_devnat_auth"
	authPath       = "/_devnat/auth"
)

func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (t *tunnelEntry) checkPassword(pass string) bool {
	if !t.hasPassword {
		return true
	}
	h := sha256.Sum256([]byte(pass))
	return subtle.ConstantTimeCompare(h[:], t.passwordHash[:]) == 1
}

func (t *tunnelEntry) cookieToken() string {
	mac := hmac.New(sha256.New, t.cookieSecret[:])
	mac.Write([]byte(t.subdomain))
	return hex.EncodeToString(mac.Sum(nil))
}

func (t *tunnelEntry) validCookie(r *http.Request) bool {
	c, err := r.Cookie(authCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	got, err := hex.DecodeString(c.Value)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, t.cookieSecret[:])
	mac.Write([]byte(t.subdomain))
	expected := mac.Sum(nil)
	return hmac.Equal(got, expected)
}

func authLimitKey(sub string, r *http.Request) string {
	return sub + "|" + clientIP(r)
}

func writeRateLimited(w http.ResponseWriter, r *http.Request, sub, next string, wait time.Duration) {
	secs := int(math.Ceil(wait.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	if wantsHTML(r) {
		renderAuthPage(w, http.StatusTooManyRequests, sub, next,
			fmt.Sprintf("Too many failed attempts. Try again in %ds.", secs))
		return
	}
	http.Error(w, fmt.Sprintf("devnat: too many failed password attempts; retry after %ds", secs), http.StatusTooManyRequests)
}

// checkVisitorAuth enforces optional password protection on an HTTP tunnel.
// It returns true if the request is authorized to proceed to the proxy, or
// false if it already wrote an auth challenge / redirect response.
func (s *Server) checkVisitorAuth(w http.ResponseWriter, r *http.Request, entry *tunnelEntry) bool {
	if !entry.hasPassword {
		return true
	}

	if r.URL.Path == authPath && r.Method == http.MethodPost {
		s.handleAuthSubmit(w, r, entry)
		return false
	}

	// Allow valid HMAC-signed session cookie for browsers.
	if entry.validCookie(r) {
		stripAuthCookie(r)
		return true
	}

	// Allow HTTP Basic Auth (works with curl -u :password and API clients).
	if _, pass, ok := r.BasicAuth(); ok {
		key := authLimitKey(entry.subdomain, r)
		if allowed, wait := s.authLimit.allow(key); !allowed {
			writeRateLimited(w, r, entry.subdomain, r.URL.RequestURI(), wait)
			return false
		}
		if entry.checkPassword(pass) {
			s.authLimit.reset(key)
			return true
		}
		s.authLimit.recordFailure(key)
	}

	w.Header().Set("Cache-Control", "no-store")
	if wantsHTML(r) {
		renderAuthPage(w, http.StatusUnauthorized, entry.subdomain, r.URL.RequestURI(), "")
		return false
	}

	w.Header().Set("WWW-Authenticate", `Basic realm="DevNAT Tunnel"`)
	http.Error(w, "devnat: password required", http.StatusUnauthorized)
	return false
}

func (s *Server) handleAuthSubmit(w http.ResponseWriter, r *http.Request, entry *tunnelEntry) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		renderAuthPage(w, http.StatusBadRequest, entry.subdomain, "/", "Invalid form submission.")
		return
	}

	pass := r.FormValue("password")
	next := sanitizeNext(r.FormValue("next"))
	key := authLimitKey(entry.subdomain, r)

	if allowed, wait := s.authLimit.allow(key); !allowed {
		writeRateLimited(w, r, entry.subdomain, next, wait)
		return
	}

	if !entry.checkPassword(pass) {
		s.authLimit.recordFailure(key)
		renderAuthPage(w, http.StatusUnauthorized, entry.subdomain, next, "Incorrect password.")
		return
	}

	s.authLimit.reset(key)
	cookie := &http.Cookie{
		Name:     authCookieName,
		Value:    entry.cookieToken(),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   !s.cfg.Dev,
	}
	if !entry.expiresAt.IsZero() {
		cookie.Expires = entry.expiresAt
	}
	http.SetCookie(w, cookie)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func wantsHTML(r *http.Request) bool {
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/html")
}

func sanitizeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") {
		return "/"
	}
	if strings.HasPrefix(next, "//") || strings.HasPrefix(next, `/\`) {
		return "/"
	}
	if strings.ContainsAny(next, "\r\n") || next == authPath {
		return "/"
	}
	return next
}

func stripAuthCookie(r *http.Request) {
	cookies := r.Cookies()
	if len(cookies) == 0 {
		return
	}
	var kept []string
	for _, c := range cookies {
		if c.Name == authCookieName {
			continue
		}
		kept = append(kept, c.Name+"="+c.Value)
	}
	if len(kept) == 0 {
		r.Header.Del("Cookie")
	} else {
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

type authPageData struct {
	Subdomain string
	Next      string
	Error     string
}

var authPageTmpl = template.Must(template.New("auth").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>DevNAT — Protected Tunnel</title>
<style>
  :root {
    --bg: #0a0a0a;
    --panel: #111113;
    --border: #1f1f23;
    --text: #ededed;
    --muted: #8a8a92;
    --accent: #3b82f6;
    --red: #ef4444;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }
  .card {
    width: 100%;
    max-width: 360px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 28px 24px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 8px;
    font-weight: 600;
    font-size: 15px;
    margin-bottom: 6px;
  }
  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--accent);
    box-shadow: 0 0 0 3px rgba(59,130,246,.18);
  }
  p { margin: 0 0 20px; color: var(--muted); font-size: 13px; }
  code {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    color: var(--text);
  }
  label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 6px; }
  input[type="password"] {
    width: 100%;
    padding: 10px 12px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--bg);
    color: var(--text);
    font-size: 14px;
    outline: none;
  }
  input[type="password"]:focus { border-color: var(--accent); }
  button {
    width: 100%;
    margin-top: 14px;
    padding: 10px 14px;
    border: none;
    border-radius: 8px;
    background: var(--accent);
    color: #fff;
    font-weight: 500;
    font-size: 14px;
    cursor: pointer;
  }
  button:hover { opacity: .92; }
  .err {
    margin-top: 12px;
    color: var(--red);
    font-size: 13px;
  }
</style>
</head>
<body>
  <form class="card" method="POST" action="/_devnat/auth">
    <div class="brand"><span class="dot"></span> DevNAT</div>
    <p>Tunnel <code>{{.Subdomain}}</code> is password protected.</p>
    <input type="hidden" name="next" value="{{.Next}}" />
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" autofocus required />
    <button type="submit">Continue</button>
    {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
  </form>
</body>
</html>
`))

func renderAuthPage(w http.ResponseWriter, status int, sub, next, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = authPageTmpl.Execute(w, authPageData{
		Subdomain: sub,
		Next:      sanitizeNext(next),
		Error:     errMsg,
	})
}
