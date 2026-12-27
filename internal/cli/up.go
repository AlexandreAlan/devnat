package cli

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/alexandrealan/devnat/internal/agent"
	"github.com/alexandrealan/devnat/internal/tunnel"
)

type upConfig struct {
	Relay     string                  `yaml:"relay" json:"relay"`
	Token     string                  `yaml:"token" json:"token"`
	Reconnect *bool                   `yaml:"reconnect,omitempty" json:"reconnect,omitempty"`
	Tunnels   map[string]tunnelConfig `yaml:"tunnels" json:"tunnels"`
}

type tunnelConfig struct {
	Type       string `yaml:"type,omitempty" json:"type,omitempty"`
	Local      string `yaml:"local" json:"local"`
	Subdomain  string `yaml:"subdomain,omitempty" json:"subdomain,omitempty"`
	Domain     string `yaml:"domain,omitempty" json:"domain,omitempty"`
	Password   string `yaml:"password,omitempty" json:"password,omitempty"`
	Expires    string `yaml:"expires,omitempty" json:"expires,omitempty"`
	Dashboard  string `yaml:"dashboard,omitempty" json:"dashboard,omitempty"`
	RemotePort int    `yaml:"remote_port,omitempty" json:"remote_port,omitempty"`
	Reconnect  *bool  `yaml:"reconnect,omitempty" json:"reconnect,omitempty"`
}

type tunnelRunner interface {
	Run(ctx context.Context) error
}

type namedRunner struct {
	name   string
	runner tunnelRunner
}

func upCmd() *cobra.Command {
	var (
		filePath string
		relayURL string
		token    string
	)

	cmd := &cobra.Command{
		Use:   "up [tunnel...]",
		Short: "Start multiple tunnels defined in a devnat.yaml (or JSON) config file",
		Long: "Start multiple HTTP and TCP tunnels together from a configuration file.\n\n" +
			"By default looks for devnat.yaml, devnat.yml, or devnat.json in the current directory.\n" +
			"Environment variables like ${DEVNAT_TOKEN} are expanded automatically.\n\n" +
			"Examples:\n" +
			"  devnat up\n" +
			"  devnat up -f stack.yaml\n" +
			"  devnat up web api",
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := resolveUpConfigPath(filePath)
			if err != nil {
				return err
			}
			cfg, err := loadUpConfig(path)
			if err != nil {
				return err
			}
			if relayURL != "" {
				cfg.Relay = relayURL
			}
			if token != "" {
				cfg.Token = token
			}
			if cfg.Relay == "" {
				cfg.Relay = envOr("DEVNAT_RELAY", "wss://devnat.example.com")
			}
			if cfg.Token == "" {
				cfg.Token = os.Getenv("DEVNAT_TOKEN")
			}

			runners, err := buildUpRunners(cfg, args)
			if err != nil {
				return err
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return runAllTunnels(ctx, runners)
		},
	}

	cmd.Flags().StringVarP(&filePath, "file", "f", "", "path to config file (default: devnat.yaml / devnat.yml / devnat.json)")
	cmd.Flags().StringVar(&relayURL, "relay", "", "override relay WebSocket URL from config")
	cmd.Flags().StringVar(&token, "token", "", "override auth token from config")
	return cmd
}

func resolveUpConfigPath(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		return explicit, nil
	}
	for _, candidate := range []string{"devnat.yaml", "devnat.yml", "devnat.json"} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", errors.New("no config file found (tried devnat.yaml, devnat.yml, devnat.json; or pass -f)")
}

func loadUpConfig(path string) (upConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return upConfig{}, fmt.Errorf("read config %q: %w", path, err)
	}
	expanded := os.ExpandEnv(string(raw))
	var cfg upConfig
	if err := yaml.Unmarshal([]byte(expanded), &cfg); err != nil {
		return upConfig{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	if len(cfg.Tunnels) == 0 {
		return upConfig{}, fmt.Errorf("config %q defines no tunnels", path)
	}
	return cfg, nil
}

func buildUpRunners(cfg upConfig, filter []string) ([]namedRunner, error) {
	var names []string
	if len(filter) > 0 {
		seen := make(map[string]struct{}, len(filter))
		for _, n := range filter {
			if _, ok := cfg.Tunnels[n]; !ok {
				return nil, fmt.Errorf("tunnel %q not found in config", n)
			}
			if _, dup := seen[n]; dup {
				continue
			}
			seen[n] = struct{}{}
			names = append(names, n)
		}
	} else {
		names = make([]string, 0, len(cfg.Tunnels))
		for n := range cfg.Tunnels {
			names = append(names, n)
		}
	}
	sort.Strings(names)

	defaultReconnect := true
	if cfg.Reconnect != nil {
		defaultReconnect = *cfg.Reconnect
	}

	usedDashboards := make(map[string]string)
	runners := make([]namedRunner, 0, len(names))

	for _, name := range names {
		tc := cfg.Tunnels[name]
		if strings.TrimSpace(tc.Local) == "" {
			return nil, fmt.Errorf("tunnel %q: local target is required", name)
		}

		var expires time.Duration
		if strings.TrimSpace(tc.Expires) != "" {
			d, err := time.ParseDuration(tc.Expires)
			if err != nil {
				return nil, fmt.Errorf("tunnel %q: invalid expires %q: %w", name, tc.Expires, err)
			}
			expires = d
		}

		reconnect := defaultReconnect
		if tc.Reconnect != nil {
			reconnect = *tc.Reconnect
		}

		mode := strings.ToLower(strings.TrimSpace(tc.Type))
		if mode == "" {
			mode = tunnel.ModeHTTP
		}

		switch mode {
		case tunnel.ModeHTTP:
			local, err := normalizeLocal(tc.Local)
			if err != nil {
				return nil, fmt.Errorf("tunnel %q: %w", name, err)
			}
			dash := strings.TrimSpace(tc.Dashboard)
			if dash != "" {
				if prev, dup := usedDashboards[dash]; dup {
					return nil, fmt.Errorf("tunnel %q: dashboard %q already assigned to tunnel %q", name, dash, prev)
				}
				usedDashboards[dash] = name
			}
			a, err := agent.New(agent.Config{
				Relay:        cfg.Relay,
				Local:        local,
				Token:        cfg.Token,
				Subdomain:    tc.Subdomain,
				CustomDomain: tc.Domain,
				Password:     tc.Password,
				Expires:      expires,
				Dashboard:    dash,
				Reconnect:    reconnect,
			})
			if err != nil {
				return nil, fmt.Errorf("tunnel %q: %w", name, err)
			}
			runners = append(runners, namedRunner{name: name, runner: a})

		case tunnel.ModeTCP:
			local, err := normalizeLocalTCP(tc.Local)
			if err != nil {
				return nil, fmt.Errorf("tunnel %q: %w", name, err)
			}
			a, err := agent.NewTCP(agent.TCPConfig{
				Relay:      cfg.Relay,
				Local:      local,
				Token:      cfg.Token,
				RemotePort: tc.RemotePort,
				Expires:    expires,
				Reconnect:  reconnect,
			})
			if err != nil {
				return nil, fmt.Errorf("tunnel %q: %w", name, err)
			}
			runners = append(runners, namedRunner{name: name, runner: a})

		default:
			return nil, fmt.Errorf("tunnel %q: unsupported type %q (expected http or tcp)", name, tc.Type)
		}
	}

	return runners, nil
}

func runAllTunnels(ctx context.Context, runners []namedRunner) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)

	for _, nr := range runners {
		wg.Add(1)
		go func(item namedRunner) {
			defer wg.Done()
			log.Printf("[%s] starting tunnel", item.name)
			if err := item.runner.Run(runCtx); err != nil {
				log.Printf("[%s] stopped with error: %v", item.name, err)
				errOnce.Do(func() {
					firstErr = fmt.Errorf("tunnel %q: %w", item.name, err)
					cancel()
				})
			}
		}(nr)
	}

	wg.Wait()
	return firstErr
}
