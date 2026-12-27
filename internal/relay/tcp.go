package relay

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/xtaci/smux"
)

type tcpEntry struct {
	owner string
	ln    net.Listener
	sess  *smux.Session
}

// tcpPool manages public TCP ports allocated to raw TCP tunnels.
type tcpPool struct {
	mu      sync.Mutex
	enabled bool
	min     int
	max     int
	inUse   map[int]*tcpEntry
}

func newTCPPool(spec string) (*tcpPool, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return &tcpPool{inUse: make(map[int]*tcpEntry)}, nil
	}
	minPort, maxPort, err := parsePortRange(spec)
	if err != nil {
		return nil, err
	}
	return &tcpPool{
		enabled: true,
		min:     minPort,
		max:     maxPort,
		inUse:   make(map[int]*tcpEntry),
	}, nil
}

func parsePortRange(spec string) (int, int, error) {
	parts := strings.Split(spec, "-")
	switch len(parts) {
	case 1:
		p, err := parsePort(parts[0])
		if err != nil {
			return 0, 0, fmt.Errorf("invalid --tcp-ports %q: %w", spec, err)
		}
		return p, p, nil
	case 2:
		lo, err := parsePort(parts[0])
		if err != nil {
			return 0, 0, fmt.Errorf("invalid --tcp-ports %q: %w", spec, err)
		}
		hi, err := parsePort(parts[1])
		if err != nil {
			return 0, 0, fmt.Errorf("invalid --tcp-ports %q: %w", spec, err)
		}
		if lo > hi {
			return 0, 0, fmt.Errorf("invalid --tcp-ports %q: start port %d > end port %d", spec, lo, hi)
		}
		return lo, hi, nil
	default:
		return 0, 0, fmt.Errorf("invalid --tcp-ports %q (expected MIN-MAX or PORT)", spec)
	}
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("port %q out of range 1..65535", s)
	}
	return p, nil
}

// listen opens a TCP listener for a raw TCP tunnel. When dev is true and no
// explicit range was configured, an ephemeral OS port is allowed.
func (p *tcpPool) listen(requested int, owner string, dev bool) (net.Listener, int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.enabled && !dev {
		return nil, 0, fmt.Errorf("TCP tunnels are disabled on this relay (configure --tcp-ports)")
	}

	if requested < 0 || requested > 65535 {
		return nil, 0, fmt.Errorf("invalid remote port: %d", requested)
	}

	if requested > 0 {
		if p.enabled && (requested < p.min || requested > p.max) {
			return nil, 0, fmt.Errorf("requested port %d outside allowed range %d-%d", requested, p.min, p.max)
		}
		if _, busy := p.inUse[requested]; busy {
			return nil, 0, fmt.Errorf("port in use: %d", requested)
		}
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", requested))
		if err != nil {
			return nil, 0, fmt.Errorf("bind port %d: %w", requested, err)
		}
		p.inUse[requested] = &tcpEntry{owner: owner, ln: ln}
		return ln, requested, nil
	}

	if !p.enabled {
		// Dev mode without explicit range: let the OS choose an ephemeral port.
		ln, err := net.Listen("tcp", ":0")
		if err != nil {
			return nil, 0, err
		}
		port := ln.Addr().(*net.TCPAddr).Port
		p.inUse[port] = &tcpEntry{owner: owner, ln: ln}
		return ln, port, nil
	}

	for port := p.min; port <= p.max; port++ {
		if _, busy := p.inUse[port]; busy {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			continue
		}
		p.inUse[port] = &tcpEntry{owner: owner, ln: ln}
		return ln, port, nil
	}
	return nil, 0, fmt.Errorf("no free TCP ports available in range %d-%d", p.min, p.max)
}

func (p *tcpPool) bindSession(port int, sess *smux.Session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.inUse[port]; ok {
		e.sess = sess
	}
}

func (p *tcpPool) release(port int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.inUse, port)
}

func (p *tcpPool) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.inUse)
}

func (p *tcpPool) countByOwner(owner string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, e := range p.inUse {
		if e.owner == owner {
			n++
		}
	}
	return n
}

func (p *tcpPool) closeAll() {
	p.mu.Lock()
	entries := make([]tcpEntry, 0, len(p.inUse))
	for _, e := range p.inUse {
		entries = append(entries, *e)
	}
	p.mu.Unlock()
	for _, e := range entries {
		if e.ln != nil {
			_ = e.ln.Close()
		}
		if e.sess != nil {
			_ = e.sess.Close()
		}
	}
}

// pipeConns copies bytes bidirectionally between two net.Conns and ensures
// both connections are closed when either direction ends.
func pipeConns(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(a, b)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(b, a)
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}
