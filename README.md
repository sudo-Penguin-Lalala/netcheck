# NetCheck

![Version](https://img.shields.io/github/v/release/sudo-Penguin-Lalala/netcheck?label=version&style=flat-square&color=blue)
![License](https://img.shields.io/badge/license-AGPL--3.0-blue?style=flat-square)

NetCheck is a self-hosted network diagnostic app designed to run probes from vantage points around the globe. It gives you distributed ping, traceroute, MTR, port testing, and SSL checks, plus native DNS and WHOIS tools running directly on your box. DNS/WHOIS/egress queries originate from your server/browser, so those services see that IP; only Globalping probes hide your origin from the target.

Everything is packed into a single, statically linked Go binary running inside a bare `scratch` container. No Python, no package managers, and no persistent disk dependencies.

![NetCheck Screenshot](preview.png)

---

## Why Run NetCheck?

When you run network tests from browser-based tools or shell scripts on your server, you hit a few common headaches:

1. **Origin IP Exposure:** Running active scans or pings against remote servers exposes your personal IP or datacenter CIDR. Target firewalls log your box, IDS/IPS rules flag your IP, and rate limiters kick in.
2. **One-Sided Routing:** Testing from your single server tells you what routes look like from *your* machine, not how real users across Europe, Asia, or South America reach your service.
3. **Split-Tunnel VPN Leaks:** Standard lookups often mask broken dual-stack configs where your IPv4 rides the VPN while your IPv6 leaks out your physical ISP connection.

NetCheck splits the job cleanly:
- **Public Network Tests:** Heavy diagnostics (Ping, Traceroute, MTR, TCP Port, SSL certificates, HTTP headers) are dispatched through edge probes on the **Globalping** network. Remote hosts see Globalping nodes; your home or server IP stays hidden.
- **Local Network Tests:** DNS queries, Reverse DNS (PTR), and WHOIS/RDAP queries run directly from your server.
- **Homelab Mode:** `TARGET_POLICY=homelab` (or legacy `ALLOW_PRIVATE_TARGETS=1`) allows private targets only for local tools (port check, DNS with a local resolver, reverse DNS). Globalping tools reject private targets: a remote probe cannot reach your LAN.


---

## What Is Inside

### Distributed Edge Probes (Globalping)
- **Multi-Hop Traceroute & MTR:** Hop-by-hop latency discovery with packet loss statistics.
- **ICMP Ping:** Packet loss detection and min/avg/max round-trip timings.
- **TCP Port Testing:** Connect checks across common and custom ports. Public targets run via Globalping; private targets in homelab mode run locally.
- **SSL / TLS Inspector:** Certificate expiration countdown, SAN list, issuer, and validity dates (expiry check only; chain/hostname validation is not performed here).
- **HTTP/HTTPS Checker:** Inspect status codes, response headers, redirects, and TLS negotiation.
- **Probe Regions:** Filter probe location by Worldwide, North America (NA), Europe (EU), Asia (AS), South America (SA), Africa (AF), or Oceania (OC).

### Native Local Diagnostics
- **DNS Engine:** Powered by `codeberg.org/miekg/dns`. Resolves 14 record types (A, AAAA, MX, NS, CNAME, TXT, SOA, CAA, SRV, PTR, HTTPS, SVCB, DNSKEY, DS). Uses a 1232-byte EDNS0 buffer to prevent UDP fragmentation and automatically retries over TCP when responses are truncated.
- **Reverse DNS (PTR):** Resolves IPv4 `in-addr.arpa` and IPv6 `ip6.arpa` pointer records.
- **WHOIS & RDAP:** Queries RDAP REST APIs (`rdap.org`) first, then falls back to a two-hop port-43 query (`whois.iana.org` -> authoritative registry). Results are cached in memory with `singleflight` deduplication.
- **Dual-Stack Egress Check:** Concurrent IPv4 and IPv6 detection via Cloudflare Anycast (`icanhazip.com`) with fallback to `ipify.org`, displaying your ASN and organization.
  - *Why browser-side calls?* Detecting dual-stack connectivity and split-tunnel VPN leaks requires testing each IP family independently. A single server connection only observes the single protocol family negotiated by the browser.
- **Request Headers Echo:** Shows the headers your browser/proxy sent to NetCheck (`/api/headers`), with secret-like values (`Authorization`, `Cookie`, `Api-Key`, ...) shown as `REDACTED`.
- **IP Ownership & Geolocation:** ASN, ISP, and country metadata lookup via `ipwho.is` (or `ipwhois.pro` with optional key), falling back to `ipapi.co` over TLS.

### Web Interface
- **Vanilla Frontend:** Native ES6 modules, zero bundlers, zero npm dependencies.
- **Embedded Assets:** HTML, CSS, JavaScript, and variable fonts (JetBrains Mono WOFF2) are baked directly into the binary with Go's `embed.FS`.
- **Keyboard Shortcuts:** Switch tools and trigger lookups without touching the mouse (`?` opens shortcut help).

---

## Quickstart

### Docker Compose (Recommended)

Save this as `docker-compose.yml`:

```yaml
services:
  netcheck:
    image: nnt25/netcheck:latest
    container_name: netcheck
    restart: unless-stopped
    stop_grace_period: 20s
    ports:
      - "7070:7070"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    healthcheck:
      test: ["CMD", "/netcheck", "-healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 5s
    # environment:
      # - PORT=7070
      # - AUTH_TOKEN=your-random-token-here
      # - TARGET_POLICY=public
      # - DISABLE_RAW_WHOIS=0
      # - TRUSTED_PROXIES=172.16.0.0/12 # Docker bridge gateway/subnet (use 127.0.0.1,::1 for host-network/systemd)
      # - TRUST_CF_HEADER=0
      # - RATE_LIMIT_RPM=60 # Set to 0 to disable rate limit (unlimited)
      # - RATE_LIMIT_BURST=20
      # - ALLOWED_ORIGINS=
      # - GLOBALPING_TOKEN=your-token-from-globalping
      # - SHUTDOWN_TIMEOUT=15s
```

Fire it up:

```bash
docker compose up -d
```

Open your browser to `http://localhost:7070`. Default bind `7070:7070` is all interfaces: set `AUTH_TOKEN`, firewall it, or use `127.0.0.1:7070:7070` for reverse-proxy-only access. `AUTH_TOKEN` is optional, recommended if reachable by untrusted users.

### Docker CLI

```bash
docker run -d \
  --name netcheck \
  -p 7070:7070 \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  nnt25/netcheck:latest
```

> **Note:** If you hit Docker Hub pull rate limits, a rate-limit-free mirror is published to GitHub Container Registry: `ghcr.io/sudo-penguin-lalala/netcheck:latest`.

---

## Configuration Reference

Configure NetCheck by passing environment variables to the container:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `PORT` | `7070` | Port the internal HTTP server binds to. |
| `AUTH_TOKEN` | unset | When set, requires `Authorization: Bearer <token>` on `/api/*` endpoints (except `/api/healthz`). |
| `TARGET_POLICY` | `public` | Network access policy (`public`, `homelab`, or `unrestricted`). `public` blocks private/loopback/IMDS; `homelab` allows private targets only for local port/DNS/rDNS; `unrestricted` disables SSRF filtering, isolated testing only. |
| `ALLOW_PRIVATE_TARGETS` | `0` | Deprecated bridge. Setting `1` maps automatically to `TARGET_POLICY=homelab`. |
| `DISABLE_RAW_WHOIS` | `0` | Disables outbound TCP port 43 WHOIS queries (`1` to disable, `0` to permit). |
| `TRUSTED_PROXIES` | empty (fail-closed) | Comma-separated CIDRs permitted to pass `X-Forwarded-For` / `X-Real-IP`. Empty trusts no proxy; `*`/`all` trusts every peer, dangerous, isolated networks only. |
| `TRUST_CF_HEADER` | `0` | Set to `1` to trust `CF-Connecting-IP` from `TRUSTED_PROXIES` (for Cloudflare Tunnel or proxy). |
| `RATE_LIMIT_RPM` | `60` | Token-bucket rate limit per client IP on `/api/*` endpoints except `/api/healthz` (requests/minute). Set to `0` or `off` to disable completely (unlimited). |
| `RATE_LIMIT_BURST` | `20` | Maximum burst capacity allowed above the steady-state rate. |
| `ALLOWED_ORIGINS` | empty | CORS allowed origins (comma-separated). Empty enforces same-origin. |
| `GLOBALPING_TOKEN` | unset | Optional Globalping API token to bump your hourly probe limits. |
| `GLOBALPING_API` | `https://api.globalping.io/v1` | Custom endpoint URL for Globalping API calls. Must be HTTPS (plain HTTP only for loopback test endpoints), with no userinfo, query, or fragment; invalid values fail probes with `502`. |
| `NETCHECK_VERSION` | `2.1` | Custom version string sent in outbound `User-Agent` and `/api/healthz`. |
| `SHUTDOWN_TIMEOUT` | `15s` | Graceful HTTP shutdown deadline before forcing socket termination. |
| `IPWHOIS_API_KEY` | unset | Optional commercial API key for `ipwho.is` lookups. |
| `RDAP_BASE_URL` | `https://rdap.org` | Custom RDAP REST base URL for WHOIS lookups. |
| `IANA_WHOIS_SERVER` | `whois.iana.org` | Custom IANA WHOIS bootstrap server for raw port-43 lookups. |

---

## Security Architecture

NetCheck is built for public or homelab use. Share links populate the form only; nothing runs until you click Run. Details: [SECURITY.md](./SECURITY.md), [DEPLOY.md](./DEPLOY.md).

1. **SSRF Evasion Protection:** Standard IP parsers fail on octal or hex IPv4 representations (`0177.0.0.1`, `0x7f.0.0.1`, `2130706433`). Our custom `ParseLooseIPv4` engine parses non-standard inputs, canonicalizes them, and filters them against RFC 1918, RFC 4291 (IPv4-mapped IPv6), CGNAT, and loopback ranges before any socket dials.
2. **Validated-IP Dialer:** `SSRFDialContext` resolves domain names and dials the validated IP directly, preventing DNS rebinding between check and connect.
3. **Timing-Safe Auth:** Token verification runs through `crypto/subtle.ConstantTimeCompare` to avoid timing side-channel leaks.
4. **Rate Limiting:** Built-in token bucket (`golang.org/x/time/rate`) allows 60 requests per minute with a burst of 20 per client IP by default. Highly configurable via `RATE_LIMIT_RPM` and `RATE_LIMIT_BURST`, or completely disabled with `RATE_LIMIT_RPM=0` (or `off`) for homelab environments.
5. **Read-Only Scratch Container:** The production image contains only the statically linked binary, CA certificates, and a minimal `/etc/passwd`. No shell, no root permissions, and no write access to disk.

---

## Local Development

Prerequisites: Go 1.27+

```bash
# Clone the repository
git clone https://github.com/sudo-Penguin-Lalala/netcheck.git
cd netcheck

# Run tests with race detection
go test -v -race ./...

# Build the statically linked binary
CGO_ENABLED=0 go build -ldflags="-s -w" -trimpath -o netcheck .

# Start the server locally
./netcheck
```

---

## License

NetCheck is open source software released under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See the [LICENSE](./LICENSE) file for details.
