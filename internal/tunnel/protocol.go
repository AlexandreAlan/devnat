package tunnel

import "time"

// TunnelPath is the WebSocket path agents use to register with the relay.
const TunnelPath = "/_tunnel"

// Supported tunnel modes. Empty mode defaults to ModeHTTP for backward
// compatibility with v0.1.0 agents.
const (
	ModeHTTP = "http"
	ModeTCP  = "tcp"
)

// RegisterRequest is sent by the agent immediately after the WebSocket
// handshake, as a single JSON text message, before the multiplexed binary
// stream takes over the connection.
type RegisterRequest struct {
	Token        string `json:"token"`
	Mode         string `json:"mode,omitempty"`
	Subdomain    string `json:"subdomain,omitempty"`
	CustomDomain string `json:"custom_domain,omitempty"`
	Password     string `json:"password,omitempty"`
	ExpiresSec   int64  `json:"expires_sec,omitempty"`
	RemotePort   int    `json:"remote_port,omitempty"`
}

// RegisterResponse is the relay's reply to a RegisterRequest.
type RegisterResponse struct {
	OK           bool       `json:"ok"`
	Mode         string     `json:"mode,omitempty"`
	URL          string     `json:"url,omitempty"`
	Subdomain    string     `json:"subdomain,omitempty"`
	CustomDomain string     `json:"custom_domain,omitempty"`
	Port         int        `json:"port,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	Error        string     `json:"error,omitempty"`
}
