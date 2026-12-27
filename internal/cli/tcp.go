package cli

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/alexandrealan/devnat/internal/agent"
)

func tcpCmd() *cobra.Command {
	var (
		relayURL   string
		token      string
		remotePort int
		expires    time.Duration
		reconnect  bool
	)

	cmd := &cobra.Command{
		Use:   "tcp [host:]port",
		Short: "Expose a local TCP service (SSH, Postgres, Redis, etc.) through the relay",
		Long: "Expose a raw local TCP service through the relay over the outbound 443 tunnel.\n\n" +
			"Examples:\n" +
			"  devnat tcp 5432\n" +
			"  devnat tcp 127.0.0.1:22 --expires 1h\n" +
			"  devnat tcp 192.168.1.10:3306 --remote-port 10006 --relay wss://devnat.example.com",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			local, err := normalizeLocalTCP(args[0])
			if err != nil {
				return err
			}
			a, err := agent.NewTCP(agent.TCPConfig{
				Relay:      relayURL,
				Local:      local,
				Token:      token,
				RemotePort: remotePort,
				Expires:    expires,
				Reconnect:  reconnect,
			})
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return a.Run(ctx)
		},
	}

	cmd.Flags().StringVar(&relayURL, "relay", envOr("DEVNAT_RELAY", "wss://devnat.example.com"), "relay WebSocket URL")
	cmd.Flags().StringVar(&token, "token", os.Getenv("DEVNAT_TOKEN"), "auth token for the relay")
	cmd.Flags().IntVar(&remotePort, "remote-port", 0, "requested public TCP port on the relay (auto if 0)")
	cmd.Flags().DurationVar(&expires, "expires", 0, "automatically close the tunnel after this duration (e.g. 30m, 2h)")
	cmd.Flags().BoolVar(&reconnect, "reconnect", true, "automatically reconnect if the tunnel drops")
	return cmd
}

// normalizeLocalTCP accepts "5432", "localhost:5432", or "192.168.1.10:22" and
// returns a host:port string.
func normalizeLocalTCP(s string) (string, error) {
	s = strings.TrimSpace(s)
	if p, err := strconv.Atoi(s); err == nil {
		if p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid port %d (expected 1..65535)", p)
		}
		return net.JoinHostPort("127.0.0.1", s), nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("invalid TCP target %q (expected port or host:port)", s)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("invalid port %q (expected 1..65535)", portStr)
	}
	return net.JoinHostPort(host, portStr), nil
}
