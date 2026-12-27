package agent

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/xtaci/smux"

	"github.com/alexandrealan/devnat/internal/tunnel"
)

// TCPConfig configures a raw TCP tunnel agent.
type TCPConfig struct {
	Relay      string                        // relay base URL, e.g. wss://devnat.example.com
	Local      string                        // local host:port, e.g. 127.0.0.1:5432
	Token      string
	RemotePort int                           // optional requested public port on the relay
	Expires    time.Duration                 // optional tunnel lifetime (0 = no expiry)
	OnReady    func(tunnel.RegisterResponse) // optional hook invoked once tunnel is open
}

// TCPAgent forwards raw TCP streams from the relay to a local TCP endpoint.
type TCPAgent struct {
	cfg TCPConfig
}

// NewTCP validates the configuration and builds a raw TCP tunnel agent.
func NewTCP(cfg TCPConfig) (*TCPAgent, error) {
	host, port, err := net.SplitHostPort(cfg.Local)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("invalid local TCP target %q (expected host:port)", cfg.Local)
	}
	if cfg.RemotePort < 0 || cfg.RemotePort > 65535 {
		return nil, fmt.Errorf("invalid --remote-port %d", cfg.RemotePort)
	}
	if cfg.Expires < 0 || (cfg.Expires > 0 && cfg.Expires < time.Second) {
		return nil, fmt.Errorf("invalid --expires %v (must be 0 or at least 1s)", cfg.Expires)
	}
	return &TCPAgent{cfg: cfg}, nil
}

// Run connects to the relay and forwards raw TCP connections until the context
// is cancelled, the tunnel expires, or the connection drops.
func (a *TCPAgent) Run(ctx context.Context) error {
	wsURL := strings.TrimRight(a.cfg.Relay, "/") + tunnel.TunnelPath
	c, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		return fmt.Errorf("connect relay: %w", err)
	}

	if err := wsjson.Write(ctx, c, tunnel.RegisterRequest{
		Token:      a.cfg.Token,
		Mode:       tunnel.ModeTCP,
		RemotePort: a.cfg.RemotePort,
		ExpiresSec: int64(a.cfg.Expires / time.Second),
	}); err != nil {
		c.Close(websocket.StatusInternalError, "register write")
		return fmt.Errorf("register: %w", err)
	}

	var resp tunnel.RegisterResponse
	if err := wsjson.Read(ctx, c, &resp); err != nil {
		c.Close(websocket.StatusInternalError, "register read")
		return fmt.Errorf("register response: %w", err)
	}
	if !resp.OK {
		c.Close(websocket.StatusNormalClosure, "rejected")
		return fmt.Errorf("relay rejected tunnel: %s", resp.Error)
	}

	tagSuffix := ""
	if resp.ExpiresAt != nil {
		rem := time.Until(*resp.ExpiresAt).Round(time.Second)
		if rem < 0 {
			rem = 0
		}
		tagSuffix = fmt.Sprintf("  [expires in %s]", rem)
	}
	log.Printf("tunnel up   %s  ->  %s%s", resp.URL, a.cfg.Local, tagSuffix)

	nc := tunnel.NetConn(context.Background(), c)
	sess, err := smux.Server(nc, tunnel.SmuxConfig())
	if err != nil {
		c.Close(websocket.StatusInternalError, "mux init")
		return fmt.Errorf("mux: %w", err)
	}
	defer sess.Close()

	var expired atomic.Bool
	if resp.ExpiresAt != nil {
		timer := time.AfterFunc(time.Until(*resp.ExpiresAt), func() {
			expired.Store(true)
			_ = sess.Close()
		})
		defer timer.Stop()
	}

	if a.cfg.OnReady != nil {
		a.cfg.OnReady(resp)
	}

	go func() {
		<-ctx.Done()
		_ = sess.Close()
	}()

	var connSeq atomic.Uint64
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if expired.Load() || (resp.ExpiresAt != nil && !time.Now().Before(resp.ExpiresAt.Add(-time.Second))) {
				log.Printf("tunnel expired (%s)", resp.URL)
				return nil
			}
			return err
		}
		id := connSeq.Add(1)
		go a.forwardStream(id, stream)
	}
}

func (a *TCPAgent) forwardStream(id uint64, stream net.Conn) {
	defer stream.Close()

	localConn, err := net.DialTimeout("tcp", a.cfg.Local, 10*time.Second)
	if err != nil {
		log.Printf("tcp #%d: local service unreachable at %s: %v", id, a.cfg.Local, err)
		return
	}
	defer localConn.Close()

	start := time.Now()
	var upBytes, downBytes int64
	done := make(chan struct{}, 2)

	go func() {
		n, _ := io.Copy(localConn, stream)
		atomic.StoreInt64(&upBytes, n)
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(stream, localConn)
		atomic.StoreInt64(&downBytes, n)
		done <- struct{}{}
	}()

	<-done
	_ = localConn.Close()
	_ = stream.Close()
	<-done

	log.Printf("tcp #%d: closed (%dB in / %dB out, %s)",
		id, atomic.LoadInt64(&upBytes), atomic.LoadInt64(&downBytes), time.Since(start).Round(time.Millisecond))
}
