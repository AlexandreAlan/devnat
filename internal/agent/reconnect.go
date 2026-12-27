package agent

import (
	"context"
	"errors"
	"math/rand/v2"
	"strings"
	"time"
)

const (
	defaultReconnectMin = time.Second
	defaultReconnectMax = 30 * time.Second
)

// permanentError wraps errors that should not be retried (invalid auth token,
// reserved subdomain, disabled feature, etc.).
type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

func isPermanent(err error) bool {
	var pe permanentError
	return errors.As(err, &pe)
}

// isRetryableRejection returns true for relay rejections that can happen
// transiently right after a disconnect while the previous session cleans up.
func isRetryableRejection(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "in use") || strings.Contains(m, "limit reached")
}

type backoff struct {
	min     time.Duration
	max     time.Duration
	current time.Duration
}

func newBackoff(min, max time.Duration) *backoff {
	if min <= 0 {
		min = defaultReconnectMin
	}
	if max <= 0 || max < min {
		max = defaultReconnectMax
		if max < min {
			max = min
		}
	}
	return &backoff{min: min, max: max, current: min}
}

func (b *backoff) next() time.Duration {
	d := b.current
	b.current *= 2
	if b.current > b.max {
		b.current = b.max
	}
	// Apply +/-20% jitter so reconnecting clients don't synchronize.
	factor := 0.8 + rand.Float64()*0.4
	return time.Duration(float64(d) * factor)
}

func (b *backoff) reset() {
	b.current = b.min
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
