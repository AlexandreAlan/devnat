package relay

import (
	"net"
	"net/http"
	"sync"
	"time"
)

type failBucket struct {
	count   int
	resetAt time.Time
}

// authLimiter throttles repeated failed password attempts per (subdomain, IP).
type authLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	buckets map[string]*failBucket
}

func newAuthLimiter(limit int, window time.Duration) *authLimiter {
	if limit <= 0 {
		limit = 10
	}
	if window <= 0 {
		window = time.Minute
	}
	return &authLimiter{
		limit:   limit,
		window:  window,
		buckets: make(map[string]*failBucket),
	}
}

// allow reports whether a password attempt for key is currently permitted.
// If blocked, it returns the remaining duration until the window resets.
func (l *authLimiter) allow(key string) (bool, time.Duration) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		return true, 0
	}
	if !now.Before(b.resetAt) {
		delete(l.buckets, key)
		return true, 0
	}
	if b.count >= l.limit {
		return false, time.Until(b.resetAt)
	}
	return true, 0
}

// recordFailure increments the failed-attempt counter for key.
func (l *authLimiter) recordFailure(key string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) > 1024 {
		for k, v := range l.buckets {
			if !now.Before(v.resetAt) {
				delete(l.buckets, k)
			}
		}
	}

	b, ok := l.buckets[key]
	if !ok || !now.Before(b.resetAt) {
		l.buckets[key] = &failBucket{
			count:   1,
			resetAt: now.Add(l.window),
		}
		return
	}
	b.count++
}

// reset clears any recorded failures for key after a successful auth.
func (l *authLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.buckets, key)
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}
