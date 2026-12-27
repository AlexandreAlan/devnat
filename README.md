# DevNAT

[![CI](https://github.com/AlexandreAlan/devnat/actions/workflows/ci.yml/badge.svg)](https://github.com/AlexandreAlan/devnat/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/AlexandreAlan/devnat)](https://github.com/AlexandreAlan/devnat/releases)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Expose any local HTTP or TCP service to the internet over a single outbound `:443` tunnel — no port forwarding, no firewall changes, no public IP.**

DevNAT is a small, self-hostable reverse-tunnel built for developers who need to
show work to a client *now* or reach a local TCP service remotely. You run a
service locally, point DevNAT at it, and get a public HTTPS URL (or public TCP
port) backed by your own relay. The agent dials **out** on port 443, so it works
behind NAT, CGNAT, dynamic IPs and corporate firewalls.

```
  Client browser            Relay (public, your VPS)        Agent (your machine)
  https://demo.example.com  *.example.com :443              devnat http 8080
        │                          │                              │
        │  GET /                   │   (outbound tunnel already    │
        │─────────────────────────▶│    opened by the agent)       │
        │                          │── stream over the tunnel ────▶│
        │                          │                              │── localhost:8080
        │                          │◀──── response ────────────────│
        │◀─────────────────────────│                              │
```

> Why not pure peer-to-peer (WebRTC / hole punching)? A normal client browser
> can only open `https://` to a name that resolves to a **public** IP. So a thin
> public relay is required. DevNAT keeps that relay minimal — it only multiplexes
> and forwards; your service and its data stay entirely on your machine.

---

## Why DevNAT?

| Feature | DevNAT | ngrok | Cloudflare Tunnel | frp |
|---|---|---|---|---|
| **100% Self-Hosted (no vendor account)** | Yes | No | No | Yes |
| **Single static binary (agent + relay)** | Yes | Agent only | Agent only | Separate (`frpc`/`frps`) |
| **Zero-config automatic HTTPS (TLS-ALPN-01)** | Yes | Yes | Yes | Manual / external proxy |
| **Built-in local request inspector (`:4040`)** | Yes | Yes | No | Basic dashboard |
| **Password-protected demo links (`--password`)** | Yes | Paid only | Access policy | Basic auth |
| **Expiring tunnels (`--expires 2h`)** | Yes | No | No | No |
| **Raw TCP tunnels (`devnat tcp`)** | Yes | Paid / limits | Requires client | Yes |
| **Custom domains (`CNAME` + auto HTTPS)** | Yes | Paid only | Requires CF DNS | Manual |
| **No interstitial warning page** | Yes | Paid only | Yes | Yes |
| **No DNS API tokens needed** | Yes (wildcard `A` only) | Yes | Requires CF DNS | Manual |

---

## Features

- **One outbound connection on 443** — traverses NAT/CGNAT without opening ports.
- **Automatic HTTPS** — per-subdomain and custom-domain Let's Encrypt
  certificates issued on demand (TLS-ALPN-01), so you only need DNS records,
  not DNS-API credentials.
- **Custom domains (`--domain`)** — point any `CNAME` (`demo.client.com →
  example.com`) at your relay and get automatic HTTPS; certificates are issued
  **only** for domains actively registered by an authenticated agent.
- **Auto-reconnect with backoff** — survives Wi-Fi switches and relay restarts,
  reclaiming the same subdomain/domain/port and preserving remaining `--expires` TTL.
- **Password-protected links (`--password`)** — minimal dark-mode unlock screen
  with `HttpOnly` HMAC cookies for browsers, HTTP Basic Auth for `curl`/APIs,
  and per-IP brute-force rate limiting (`429 Too Many Requests`).
- **Expiring tunnels (`--expires`)** — auto-close demo links after a TTL (e.g.
  `30m`, `2h`), with optional relay-side `--max-ttl` enforcement.
- **Raw TCP tunnels (`devnat tcp`)** — expose SSH, Postgres, Redis or any TCP
  service over the same outbound `:443` multiplexed tunnel.
- **Local request inspector + Replay (`:4040`)** — dark-mode dashboard with
  live URL/copy button, connection status, TTL countdown, request/response
  headers & JSON body viewer (with sensitive header redaction), search/status
  filters, and one-click local webhook **Replay**.
- **Multi-tunnel stack (`devnat up`)** — launch HTTP and TCP tunnels together
  from a single `devnat.yaml` (or `devnat.json`) with `${ENV}` expansion.
- **Multi-user token registry (`--tokens-file`)** — per-token reserved
  subdomains, reserved custom domains, TCP permission, and per-user tunnel caps.
- **Single static binary** — same binary is both `agent` and `relay`.
- **Token auth & relay limits** — constant-time shared secret verification plus
  optional `--max-tunnels` cap.

---

## Quickstart

### 1. Run the relay (once, on a public host)

Point DNS at the relay host:

```
*.example.com   A   <relay-ip>
example.com     A   <relay-ip>
```

Then start it:

```bash
devnat relay --domain example.com --email you@example.com --token "$(openssl rand -hex 24)"
```

To also allow raw TCP tunnels (`devnat tcp`), custom CNAME domains (`--domain`),
and a multi-user registry (`--tokens-file`):

```bash
devnat relay --domain example.com --email you@example.com \
  --tokens-file /etc/devnat/tokens.yaml \
  --tcp-ports 10000-10100 \
  --allow-custom-domains \
  --max-ttl 24h \
  --max-tunnels 50
```

Example `tokens.yaml` (JSON is also accepted):

```yaml
users:
  - name: alice
    token: ${ALICE_TOKEN}
    subdomains: ["alice", "staging"]
    custom_domains: ["demo.client.com"]
    allow_random: true
    allow_tcp: true
    max_tunnels: 5
  - name: guest
    token: ${GUEST_TOKEN}
    subdomains: ["guest"]
    allow_random: false
    allow_tcp: false
    max_tunnels: 1
```

Or with Docker:

```bash
cp .env.example .env   # fill in DEVNAT_DOMAIN, DEVNAT_EMAIL, DEVNAT_TOKEN
docker compose up -d --build
```

### 2. Expose a local HTTP service (on the developer's machine)

```bash
devnat http 8080 --relay wss://example.com --token <same-token>
#  tunnel up   https://a1b2c3d4e5.example.com  ->  http://127.0.0.1:8080
#  dashboard   http://127.0.0.1:4040
```

Pick a friendly subdomain, add a visitor password, and auto-expire the link:

```bash
devnat http 3000 \
  --subdomain acme-demo \
  --password "show-client" \
  --expires 2h \
  --relay wss://example.com --token <token>
#  tunnel up   https://acme-demo.example.com  ->  http://127.0.0.1:3000  [protected, expires in 2h0m0s]
```

Or use a custom domain (`CNAME demo.client.com -> example.com`):

```bash
devnat http 3000 --domain demo.client.com --relay wss://example.com --token <token>
#  tunnel up   https://demo.client.com  ->  http://127.0.0.1:3000
```

Visitors in a browser see a password prompt when `--password` is set; API/CLI
clients can authenticate with HTTP Basic Auth (`curl -u :show-client https://acme-demo.example.com`).

### 3. Expose a raw local TCP service (SSH, Postgres, Redis, etc.)

```bash
devnat tcp 5432 --expires 1h --relay wss://example.com --token <token>
#  tunnel up   tcp://example.com:10000  ->  127.0.0.1:5432  [expires in 1h0m0s]

# Connect from anywhere:
psql -h example.com -p 10000 -U postgres
```

### 4. Run multiple tunnels together (`devnat up`)

Create a `devnat.yaml` (or `devnat.json`) in your project:

```yaml
relay: wss://example.com
token: ${DEVNAT_TOKEN}
reconnect: true

tunnels:
  web:
    type: http
    local: 3000
    subdomain: acme-web
    password: ${DEMO_PASSWORD}
    expires: 2h
    dashboard: 127.0.0.1:4040
  api:
    type: http
    local: localhost:8000
    subdomain: acme-api
  db:
    type: tcp
    local: 5432
    expires: 2h
```

Start all tunnels (or a subset):

```bash
devnat up             # starts web, api, and db together
devnat up web api     # starts only web and api
```

Stop any tunnel early with `Ctrl-C`.

---

## Try it locally (no domain, no TLS)

Most browsers resolve `*.localhost` to `127.0.0.1`, so you can test both HTTP
and TCP flows on one machine (in `--dev` mode, TCP tunnels automatically use an
ephemeral port if `--tcp-ports` is omitted):

```bash
# terminal 1 — relay in dev mode
devnat relay --dev --domain localhost --addr :8000

# terminal 2 — something to expose
python3 -m http.server 8080

# terminal 3 — HTTP tunnel (optional: --password demo --expires 15m)
devnat http 8080 --relay ws://localhost:8000

# or a raw TCP tunnel
devnat tcp 5432 --relay ws://localhost:8000
```

---

## Configuration

Every flag has an environment-variable equivalent where noted.

### Relay (`devnat relay`)

| Flag | Env | Default | Description |
|------|-----|---------|-------------|
| `--domain` | `DEVNAT_DOMAIN` | — (required) | Public base domain. |
| `--addr` | `DEVNAT_ADDR` | `:443` | Listen address. |
| `--email` | `DEVNAT_EMAIL` | — | ACME contact email for TLS. |
| `--token` | `DEVNAT_TOKEN` | empty | Shared secret; empty = open relay (unless `--tokens-file` is set). |
| `--tokens-file` | `DEVNAT_TOKENS_FILE` | empty | JSON/YAML multi-user registry (per-token reserved domains, TCP toggle, quotas). |
| `--tcp-ports` | `DEVNAT_TCP_PORTS` | empty | Port range for raw TCP tunnels (e.g. `10000-10100`); empty disables TCP in prod. |
| `--allow-custom-domains` | `DEVNAT_ALLOW_CUSTOM_DOMAINS` | `false` | Allow custom CNAME domains with on-demand TLS (requires auth in prod). |
| `--max-ttl` | `DEVNAT_MAX_TTL` | empty | Maximum tunnel lifetime (e.g. `24h`); empty = unlimited. |
| `--max-tunnels` | `DEVNAT_MAX_TUNNELS` | `0` | Maximum concurrent active tunnels (`0` = unlimited). |
| `--dev` | — | `false` | Plain HTTP, no TLS (local testing). |
| — | `DEVNAT_CERT_DIR` | platform default | Where certificates are stored. |

### HTTP Agent (`devnat http [host:]port`)

| Flag | Env | Default | Description |
|------|-----|---------|-------------|
| `--relay` | `DEVNAT_RELAY` | `wss://devnat.example.com` | Relay WebSocket URL. |
| `--token` | `DEVNAT_TOKEN` | empty | Auth token for the relay. |
| `--subdomain` | — | random | Requested subdomain under the relay's base domain. |
| `--domain` | — | empty | Custom FQDN `CNAME`'d to the relay (mutually exclusive with `--subdomain`). |
| `--password` | `DEVNAT_PASSWORD` | empty | Require a password from visitors (browser gate + Basic Auth). |
| `--expires` | — | `0` | Auto-close tunnel after duration (e.g. `30m`, `2h`). |
| `--dashboard` | — | `127.0.0.1:4040` | Local inspector address (empty to disable). |
| `--reconnect` | — | `true` | Automatically reconnect with exponential backoff if the tunnel drops. |

### TCP Agent (`devnat tcp [host:]port`)

| Flag | Env | Default | Description |
|------|-----|---------|-------------|
| `--relay` | `DEVNAT_RELAY` | `wss://devnat.example.com` | Relay WebSocket URL. |
| `--token` | `DEVNAT_TOKEN` | empty | Auth token for the relay. |
| `--remote-port` | — | `0` (auto) | Requested public TCP port on the relay. |
| `--expires` | — | `0` | Auto-close tunnel after duration (e.g. `30m`, `2h`). |
| `--reconnect` | — | `true` | Automatically reconnect with exponential backoff if the tunnel drops. |

### Multi-tunnel (`devnat up [tunnel...]`)

| Flag | Env | Default | Description |
|------|-----|---------|-------------|
| `-f`, `--file` | — | `devnat.yaml` / `.yml` / `.json` | Path to multi-tunnel config file. |
| `--relay` | `DEVNAT_RELAY` | from config | Override relay WebSocket URL. |
| `--token` | `DEVNAT_TOKEN` | from config | Override auth token. |

---

## Install a prebuilt binary

Every `v*` tag is built and published to [GitHub Releases](https://github.com/AlexandreAlan/devnat/releases)
via `goreleaser` (see `.github/workflows/release.yml`). Download the binary for your OS/arch,
no Go toolchain required.

## Build from source

```bash
make build         # -> ./devnat
make test          # go test -race ./...
make run-relay-dev # build + run a local dev relay
```

Requires Go 1.26+.

---

## Deployment notes

- The relay wants to own `:443`. If the host already runs Nginx for other sites,
  either give the relay its own host/IP, or front it with an Nginx `stream {}`
  block doing SNI passthrough to the relay container.
- If you enable `--tcp-ports` (e.g. `10000-10100`), open that TCP range in your
  VPS firewall.
- With `network_mode: host`, container port mapping is ignored; the relay binds
  `:443` (and any configured TCP range) directly on the host (the compose file
  adds `NET_BIND_SERVICE`).
- Certificates persist in the `certs` volume — don't wipe it between deploys or
  you'll re-issue on every restart and may hit Let's Encrypt rate limits.

## Security

- Always set `--token` or `--tokens-file` on a public relay; otherwise anyone
  can open tunnels.
- `--allow-custom-domains` requires auth in production and only authorizes ACME
  certificate issuance while a tunnel for that domain is actively open.
- Leave `--tcp-ports` empty if you don't need raw TCP tunnels on a public relay.
- Tunnelled HTTP traffic terminates TLS at the relay and travels to your machine
  over the encrypted tunnel. The relay sees decrypted HTTP (it has to route by
  host), so run relays you trust.
- Never commit your `.env` or tokens file.

## Roadmap

- [x] Password-protected links (`--password`) for client demos
- [x] Expiring tunnels (`--expires 2h`)
- [x] Raw TCP tunnels (databases, SSH), not just HTTP
- [x] Custom domains (`CNAME` to the relay)
- [x] Per-token reserved subdomains + a multi-user registry

## License

MIT © Alexandre Alan
