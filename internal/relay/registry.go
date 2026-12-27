package relay

import (
	"crypto/rand"
	"crypto/sha256"
	"sync"
	"time"

	"github.com/xtaci/smux"
)

type tunnelEntry struct {
	subdomain    string // subdomain label or custom domain FQDN (used for auth label & cookie scope)
	owner        string // optional multi-user token owner name
	session      *smux.Session
	hasPassword  bool
	passwordHash [32]byte
	cookieSecret [32]byte
	expiresAt    time.Time
}

// registry maps active subdomains and custom domains to their agent
// multiplexer sessions.
type registry struct {
	mu            sync.RWMutex
	tunnels       map[string]*tunnelEntry
	customDomains map[string]*tunnelEntry
}

func newRegistry() *registry {
	return &registry{
		tunnels:       make(map[string]*tunnelEntry),
		customDomains: make(map[string]*tunnelEntry),
	}
}

func newTunnelEntry(label, owner, password string, expiresAt time.Time) *tunnelEntry {
	entry := &tunnelEntry{
		subdomain: label,
		owner:     owner,
		expiresAt: expiresAt,
	}
	if password != "" {
		entry.hasPassword = true
		entry.passwordHash = sha256.Sum256([]byte(password))
		_, _ = rand.Read(entry.cookieSecret[:])
	}
	return entry
}

// reserve claims a subdomain before the session is ready. It returns false if
// the subdomain is already taken.
func (r *registry) reserve(sub, owner, password string, expiresAt time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.tunnels[sub]; exists {
		return false
	}
	r.tunnels[sub] = newTunnelEntry(sub, owner, password, expiresAt)
	return true
}

// bind attaches the live session to a previously reserved subdomain.
func (r *registry) bind(sub string, sess *smux.Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, ok := r.tunnels[sub]; ok {
		t.session = sess
	}
}

func (r *registry) remove(sub string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.tunnels, sub)
}

// get returns the live tunnel entry for a subdomain, if one is bound and not
// expired.
func (r *registry) get(sub string) (*tunnelEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return liveEntry(r.tunnels[sub])
}

// reserveCustom claims a custom FQDN before the session is ready.
func (r *registry) reserveCustom(domain, owner, password string, expiresAt time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.customDomains[domain]; exists {
		return false
	}
	r.customDomains[domain] = newTunnelEntry(domain, owner, password, expiresAt)
	return true
}

func (r *registry) bindCustom(domain string, sess *smux.Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, ok := r.customDomains[domain]; ok {
		t.session = sess
	}
}

func (r *registry) removeCustom(domain string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.customDomains, domain)
}

func (r *registry) getCustom(domain string) (*tunnelEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return liveEntry(r.customDomains[domain])
}

// hasCustomDomain reports whether domain is currently reserved/active on this
// relay. Used by the on-demand TLS decision function to prevent ACME abuse.
func (r *registry) hasCustomDomain(domain string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.customDomains[domain]
	if !ok {
		return false
	}
	if !t.expiresAt.IsZero() && time.Now().After(t.expiresAt) {
		return false
	}
	return true
}

func liveEntry(t *tunnelEntry) (*tunnelEntry, bool) {
	if t == nil || t.session == nil {
		return nil, false
	}
	if !t.expiresAt.IsZero() && time.Now().After(t.expiresAt) {
		return nil, false
	}
	return t, true
}

func (r *registry) count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.tunnels) + len(r.customDomains)
}

func (r *registry) countByOwner(owner string) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n := 0
	for _, t := range r.tunnels {
		if t.owner == owner {
			n++
		}
	}
	for _, t := range r.customDomains {
		if t.owner == owner {
			n++
		}
	}
	return n
}

// closeAll closes every bound smux session so agents detect relay shutdown
// immediately instead of hanging on hijacked WebSocket connections.
func (r *registry) closeAll() {
	r.mu.RLock()
	sessions := make([]*smux.Session, 0, len(r.tunnels)+len(r.customDomains))
	for _, t := range r.tunnels {
		if t.session != nil {
			sessions = append(sessions, t.session)
		}
	}
	for _, t := range r.customDomains {
		if t.session != nil {
			sessions = append(sessions, t.session)
		}
	}
	r.mu.RUnlock()
	for _, sess := range sessions {
		_ = sess.Close()
	}
}
