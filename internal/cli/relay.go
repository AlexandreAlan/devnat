package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/alexandrealan/devnat/internal/relay"
)

func relayCmd() *cobra.Command {
	var (
		cfg        relay.Config
		maxTTLSpec string
	)

	defaultMaxTunnels := 0
	if v := os.Getenv("DEVNAT_MAX_TUNNELS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			defaultMaxTunnels = n
		}
	}
	defaultAllowCustom, _ := strconv.ParseBool(os.Getenv("DEVNAT_ALLOW_CUSTOM_DOMAINS"))

	cmd := &cobra.Command{
		Use:   "relay",
		Short: "Run the public relay/gateway",
		Long: "Run the public relay/gateway.\n\n" +
			"Production (auto HTTPS, needs *.domain DNS -> this host):\n" +
			"  devnat relay --domain devnat.example.com --email you@example.com --token <secret>\n\n" +
			"With raw TCP tunnels and custom CNAME domains enabled:\n" +
			"  devnat relay --domain devnat.example.com --email you@example.com --token <secret> --tcp-ports 10000-10100 --allow-custom-domains\n\n" +
			"Local development (plain HTTP):\n" +
			"  devnat relay --dev --domain localhost --addr :8000",
		RunE: func(cmd *cobra.Command, args []string) error {
			if maxTTLSpec != "" {
				d, err := time.ParseDuration(maxTTLSpec)
				if err != nil {
					return fmt.Errorf("invalid --max-ttl %q: %w", maxTTLSpec, err)
				}
				cfg.MaxTTL = d
			}
			srv, err := relay.New(cfg)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return srv.Run(ctx)
		},
	}

	cmd.Flags().StringVar(&cfg.Addr, "addr", envOr("DEVNAT_ADDR", ":443"), "listen address")
	cmd.Flags().StringVar(&cfg.Domain, "domain", os.Getenv("DEVNAT_DOMAIN"), "public base domain (e.g. devnat.example.com)")
	cmd.Flags().StringVar(&cfg.Token, "token", os.Getenv("DEVNAT_TOKEN"), "shared auth token (empty disables auth unless --tokens-file is set)")
	cmd.Flags().StringVar(&cfg.TokensFile, "tokens-file", os.Getenv("DEVNAT_TOKENS_FILE"), "JSON/YAML file with per-user tokens, quotas, and reserved domains")
	cmd.Flags().StringVar(&cfg.Email, "email", os.Getenv("DEVNAT_EMAIL"), "ACME contact email for automatic TLS")
	cmd.Flags().BoolVar(&cfg.Dev, "dev", false, "dev mode: plain HTTP, no TLS")
	cmd.Flags().StringVar(&cfg.TCPPorts, "tcp-ports", os.Getenv("DEVNAT_TCP_PORTS"), "port range for raw TCP tunnels (e.g. 10000-10100; empty disables in prod)")
	cmd.Flags().StringVar(&maxTTLSpec, "max-ttl", os.Getenv("DEVNAT_MAX_TTL"), "maximum tunnel duration (e.g. 24h; empty = unlimited)")
	cmd.Flags().IntVar(&cfg.MaxTunnels, "max-tunnels", defaultMaxTunnels, "maximum concurrent active tunnels (0 = unlimited)")
	cmd.Flags().BoolVar(&cfg.AllowCustomDomains, "allow-custom-domains", defaultAllowCustom, "allow custom CNAME domains with on-demand TLS (requires --token in prod)")
	return cmd
}
