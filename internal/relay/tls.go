package relay

import (
	"context"
	"crypto/tls"
	"net/http"
	"os"

	"github.com/caddyserver/certmagic"
)

// listenAndServeTLS serves the relay over HTTPS, issuing per-subdomain (and
// optionally active custom-domain) certificates on demand via TLS-ALPN-01.
func (s *Server) listenAndServeTLS(srv *http.Server) error {
	if dir := os.Getenv("DEVNAT_CERT_DIR"); dir != "" {
		certmagic.Default.Storage = &certmagic.FileStorage{Path: dir}
	}

	certmagic.DefaultACME.Agreed = true
	certmagic.DefaultACME.Email = s.cfg.Email

	cfg := certmagic.NewDefault()
	cfg.OnDemand = &certmagic.OnDemandConfig{
		DecisionFunc: func(ctx context.Context, name string) error {
			return s.allowTLSName(name)
		},
	}

	tlsConfig := cfg.TLSConfig()
	tlsConfig.NextProtos = append([]string{"h2", "http/1.1"}, tlsConfig.NextProtos...)

	ln, err := tls.Listen("tcp", srv.Addr, tlsConfig)
	if err != nil {
		return err
	}
	return srv.Serve(ln)
}
