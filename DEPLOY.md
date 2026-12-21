# NetCheck Deployment Guide

This guide covers deploying NetCheck behind common reverse proxies (Caddy, Nginx, Traefik, Apache, Cloudflare), directly on a LAN/VPS, or on bare metal.

---

## 1. Container Hardening Overview

NetCheck v2 runs as a single, statically compiled Go binary inside a bare `scratch` container. Because the application holds all state in memory (LRU caches and token-bucket limiters), the container requires no writable storage and no volume mounts.

Key deployment characteristics:
- **Port:** Defaults to `7070` (override via `PORT=7070`).
- **Filesystem:** Run with `read_only: true`. The binary needs no scratch space or temporary directories on disk.
- **Capabilities:** Drop everything (`cap_drop: [ALL]`). Probes execute over standard TCP/UDP and HTTP sockets; raw socket capabilities (`CAP_NET_RAW`, `CAP_NET_ADMIN`) are unnecessary.
- **User:** Runs as unprivileged user `10001` (configured in the scratch container's `/etc/passwd`).
- **Health Check:** `GET /api/healthz` returns JSON with status code `200` (`{"status":"ok","version":"2.1","auth_required":...}`).

---

## 2. Docker Compose (reverse-proxy pattern)

Save this configuration as `docker-compose.yml`:

```yaml
services:
  netcheck:
    image: nnt25/netcheck:latest
    container_name: netcheck
    restart: unless-stopped
    stop_grace_period: 20s
    ports:
      # Proxy pattern: localhost bind, only reachable through your reverse proxy.
      # Direct LAN access instead: use "7070:7070" (all interfaces) + AUTH_TOKEN/firewall. See README bind warning.
      - "127.0.0.1:7070:7070"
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
      # - AUTH_TOKEN=your-32-char-random-token-here
      # - TARGET_POLICY=public # public | homelab | unrestricted
      # - DISABLE_RAW_WHOIS=0 # Set to 1 to block outbound TCP port 43
      # - TRUSTED_PROXIES=172.16.0.0/12 # Empty (fail-closed) by default; use 127.0.0.1,::1 only on host network/systemd
      # - TRUST_CF_HEADER=0 # Set to 1 only when behind Cloudflare
      # - RATE_LIMIT_RPM=60 # Set to 0 to disable rate limit (unlimited)
      # - RATE_LIMIT_BURST=20
      # - GLOBALPING_TOKEN=your-token-from-globalping
      # - ALLOWED_ORIGINS=https://netcheck.example.com
      # - SHUTDOWN_TIMEOUT=15s
```

Start the service:

```bash
docker compose up -d
```

---

## 3. Reverse Proxy Setups

Always pair NetCheck with a TLS-terminating reverse proxy when exposing it to the internet, and set `AUTH_TOKEN` if untrusted users can reach it. Make sure your proxy passes `Host`, `X-Real-IP`, and `X-Forwarded-For` so the rate limiter and client IP tools work accurately.

Since v2.1.0, `TRUSTED_PROXIES` defaults to empty (fail-closed); without setting it to your proxy's IP/CIDR, forwarded client IPs are ignored.

### Caddy (Recommended)

Caddy handles automatic HTTPS provisioning and certificate renewals out of the box:

```caddyfile
netcheck.example.com {
    reverse_proxy 127.0.0.1:7070 {
        header_up Host {host}
        header_up X-Real-IP {remote_host}
        header_up -CF-Connecting-IP
    }
}
```

*Required Environment:* Set `TRUSTED_PROXIES` to the peer IP/CIDR NetCheck sees Caddy connect from: `127.0.0.1,::1` when NetCheck runs on the host (systemd / `network_mode: host`), or the Docker bridge gateway/subnet (e.g. `172.16.0.0/12`, or the exact gateway from `docker network inspect`) when NetCheck runs in Docker bridge networking (`TRUST_CF_HEADER` remains `0` by default).

---

### Nginx

Standard Nginx virtual host with HTTP/2 and extended read timeouts for deep traceroutes:

```nginx
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on; # Nginx >= 1.25.1; older Nginx: use `listen 443 ssl http2;` instead
    server_name netcheck.example.com;

    ssl_certificate     /etc/ssl/certs/netcheck.crt;
    ssl_certificate_key /etc/ssl/private/netcheck.key;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;

    location / {
        proxy_pass         http://127.0.0.1:7070;
        proxy_http_version 1.1;

        proxy_set_header   Host $host;
        proxy_set_header   X-Real-IP $remote_addr;
        proxy_set_header   X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;
        proxy_set_header   CF-Connecting-IP "";

        # Traceroutes and deep MTRs can take up to 35 seconds to finish
        proxy_read_timeout 60s;
        proxy_connect_timeout 10s;
    }
}
```

*Required Environment:* Set `TRUSTED_PROXIES=127.0.0.1,::1` for host-network/systemd deployments, or your Docker bridge gateway/subnet (e.g. `172.16.0.0/12`) for Docker Compose bridge deployments (`TRUST_CF_HEADER=0`).

---

### Traefik v3 (File Provider)

```yaml
http:
  middlewares:
    strip-cf-header:
      headers:
        customRequestHeaders:
          CF-Connecting-IP: ""

  routers:
    netcheck-secure:
      rule: "Host(`netcheck.example.com`)"
      entryPoints:
        - websecure
      middlewares:
        - strip-cf-header
      service: netcheck-service
      tls:
        certResolver: letsencrypt

  services:
    netcheck-service:
      loadBalancer:
        servers:
          # Traefik in a container cannot reach the host via 127.0.0.1.
          # Same Docker network: use the NetCheck service/container name.
          # NetCheck on the host instead: use
          # http://host.docker.internal:7070 and add
          # extra_hosts: ["host.docker.internal:host-gateway"] to Traefik.
          - url: "http://netcheck:7070"
```

*Required Environment:* Set `TRUSTED_PROXIES` to the address NetCheck sees Traefik connect from: the Docker bridge/network CIDR (e.g. `172.16.0.0/12`, or your specific Traefik container IP/subnet), not `127.0.0.1` unless Traefik runs on the host network namespace.

---

### Apache 2.4

Make sure `mod_proxy`, `mod_proxy_http`, `mod_ssl`, and `mod_headers` (for the `RequestHeader` directive below) are enabled:

```apache
<VirtualHost *:443>
    ServerName netcheck.example.com

    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/netcheck.crt
    SSLCertificateKeyFile /etc/ssl/private/netcheck.key

    ProxyPreserveHost On
    ProxyPass / http://127.0.0.1:7070/
    ProxyPassReverse / http://127.0.0.1:7070/

    RequestHeader unset CF-Connecting-IP

    # Allow long traceroute probe timeouts
    ProxyTimeout 60
</VirtualHost>
```

*Required Environment:* Set `TRUSTED_PROXIES=127.0.0.1,::1` for host-network/systemd deployments, or your Docker bridge gateway/subnet (e.g. `172.16.0.0/12`) for Docker Compose bridge deployments (`TRUST_CF_HEADER=0`).

---

## 4. Cloudflare Deployment Patterns

### 4.1 Cloudflare Tunnel (`cloudflared`) (Recommended)

When using Cloudflare Tunnel, no inbound ports need to be opened on your firewall or router. The `cloudflared` daemon runs locally and establishes outbound connections to Cloudflare's edge.

Because `cloudflared` proxies HTTP requests to NetCheck **locally**, the incoming TCP connection to NetCheck originates from `127.0.0.1`, `::1`, or Docker's internal bridge network (`172.16.0.0/12`), **not** from Cloudflare's public IP addresses.

Cloudflare automatically passes the visitor's real IP via the `CF-Connecting-IP` header. By default, `TRUSTED_PROXIES` is empty (fail-closed) and `TRUST_CF_HEADER` is disabled (`0`). To trust `CF-Connecting-IP` from your `cloudflared` proxy, set **both** your specific proxy IP/subnet and `TRUST_CF_HEADER=1`:

```env
TRUSTED_PROXIES=127.0.0.1,::1,172.16.0.0/12
TRUST_CF_HEADER=1
```

#### Pattern A: NetCheck behind an existing host `cloudflared`

Use this if `cloudflared` is already installed as a systemd service or running outside this Compose file:

```yaml
services:
  netcheck:
    image: nnt25/netcheck:latest
    container_name: netcheck
    restart: unless-stopped
    stop_grace_period: 20s
    ports:
      # Proxy-only: localhost bind so only local processes (cloudflared) can access port 7070
      - "127.0.0.1:7070:7070"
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
    environment:
      # - PORT=7070
      - TRUSTED_PROXIES=127.0.0.1,::1,172.16.0.0/12
      - TRUST_CF_HEADER=1
      - TARGET_POLICY=public
      # - RATE_LIMIT_RPM=60 # Set to 0 to disable (unlimited)
      # - RATE_LIMIT_BURST=20
      # - GLOBALPING_TOKEN=your-token
```

In your Cloudflare Zero Trust dashboard or `config.yml`, route the public hostname to:
```
http://localhost:7070
```

#### Pattern B: All-in-One Compose (NetCheck + `cloudflared` Sidecar)

Use this if you want `cloudflared` to run in the same `docker-compose.yml`:

```yaml
services:
  netcheck:
    image: nnt25/netcheck:latest
    container_name: netcheck
    restart: unless-stopped
    stop_grace_period: 20s
    expose:
      - "7070"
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
    environment:
      # - PORT=7070
      - TRUSTED_PROXIES=172.16.0.0/12
      - TRUST_CF_HEADER=1
      - TARGET_POLICY=public
      # - RATE_LIMIT_RPM=60 # Set to 0 to disable (unlimited)
      # - RATE_LIMIT_BURST=20
      # - GLOBALPING_TOKEN=your-token

  tunnel:
    image: cloudflare/cloudflared:latest
    container_name: cloudflared
    restart: unless-stopped
    command: tunnel run
    environment:
      - TUNNEL_TOKEN=eyJh...your-tunnel-token-here...
```

In your Cloudflare Zero Trust dashboard, set the service URL for the tunnel to:
```
http://netcheck:7070
```

---

### 4.2 Cloudflare CDN (Direct Public Origin with Proxied DNS)

Use this pattern if your server exposes public ports (e.g., port 443) directly to the public internet and traffic is routed through Cloudflare's public edge proxies:

- **Behind a local reverse proxy (Nginx/Caddy/Traefik on the host):** If Nginx or Caddy terminates TLS on the host and proxies to `127.0.0.1:7070`, NetCheck's direct TCP peer is your local proxy—**not** Cloudflare's edge IPs. Set `TRUSTED_PROXIES` to `127.0.0.1,::1` if NetCheck runs on the host (systemd / `network_mode: host`), or to the Docker bridge gateway/subnet (e.g. `172.16.0.0/12`) if NetCheck runs in Docker bridge networking, and restrict incoming origin traffic at your reverse proxy to Cloudflare's edge IPs before forwarding `CF-Connecting-IP`.
- **Direct TCP / PROXY protocol from Cloudflare:** Only when Cloudflare connects directly to NetCheck's TCP peer (or via PROXY protocol) is the direct socket peer one of Cloudflare's public edge IPs. Configure NetCheck to trust Cloudflare's published IP ranges and opt in to `CF-Connecting-IP`:

```env
TRUSTED_PROXIES=173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,108.162.192.0/18,190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,162.158.0.0/15,104.16.0.0/13,104.24.0.0/14,172.64.0.0/13,131.0.72.0/22,2400:cb00::/32,2606:4700::/32,2803:f800::/32,2405:b500::/32,2405:8100::/32,2a06:98c0::/29,2c0f:f248::/32
TRUST_CF_HEADER=1
```

Direct clients connecting outside Cloudflare will have any spoofed `CF-Connecting-IP` or `X-Forwarded-For` headers ignored.

> [!IMPORTANT]
> **Non-Cloudflare Reverse Proxies (Nginx, Caddy, Traefik):**
> If you are deploying behind a standard reverse proxy on `127.0.0.1` without Cloudflare in front, ensure your proxy strips or does not forward `CF-Connecting-IP` headers from untrusted clients to prevent rate limit evasion:
> - **Nginx:** `proxy_set_header CF-Connecting-IP "";`
> - **Caddy:** `header_up -CF-Connecting-IP`
> - **Traefik:** Strip `CF-Connecting-IP` via custom request headers middleware.

---

## 5. Systemd Service (Bare Metal / No Docker)

If you prefer running without containers:

1. Build the binary:
   ```bash
   CGO_ENABLED=0 go build -ldflags="-s -w" -trimpath -o /usr/local/bin/netcheck .
   ```
2. Create an unprivileged user:
   ```bash
   useradd -r -s /bin/false -U netcheck
   ```
3. Save `/etc/systemd/system/netcheck.service`:
   ```ini
   [Unit]
   Description=NetCheck Network Diagnostic Service
   After=network.target

   [Service]
   Type=simple
   User=netcheck
   Group=netcheck
   Environment=PORT=7070
   Environment=TARGET_POLICY=public
   # Binary binds all interfaces on PORT. Set AUTH_TOKEN if untrusted users can reach it:
   # Environment=AUTH_TOKEN=your-random-token-here
   # Only if behind a local reverse proxy:
   # Environment=TRUSTED_PROXIES=127.0.0.1,::1
   ExecStart=/usr/local/bin/netcheck
   Restart=always
   RestartSec=5
   LimitNOFILE=65535

   # Security Sandboxing
   ProtectSystem=strict
   ProtectHome=true
   NoNewPrivileges=true
   PrivateTmp=true

   [Install]
   WantedBy=multi-user.target
   ```
4. Enable and start:
   ```bash
   systemctl daemon-reload
   systemctl enable --now netcheck
   ```

---

## 6. Upgrades & Maintenance

> **Action required if behind a proxy:** `TRUSTED_PROXIES` now defaults to empty (fail-closed). If NetCheck sits behind Caddy/Nginx/Traefik/Apache/cloudflared, set `TRUSTED_PROXIES` to your proxy's IP/CIDR or forwarded client IPs are ignored (rate limiting and client-IP display will show the proxy). Behind Cloudflare Tunnel/CDN, also set `TRUST_CF_HEADER=1`. Direct/no-proxy installs: no change. Compose continues to bind `7070:7070` (all interfaces; switch to `127.0.0.1:7070:7070` behind a proxy) and now tags local builds as `netcheck:local`. `ALLOW_PRIVATE_TARGETS=1` still maps to `homelab`, but loopback/IMDS are now always blocked.

Check the logs after upgrading (`docker compose logs -f`): if you see a repeating `[WARN] Forwarded headers received from untrusted peer ...` (at most every 10 minutes), you have not migrated yet — set `TRUSTED_PROXIES` to the peer address named in the warning (plus `TRUST_CF_HEADER=1` behind Cloudflare) and recreate the container; until then all clients share one rate-limit bucket. A startup `[WARN] AUTH_TOKEN unset` means anyone who can reach the instance can run probes; set `AUTH_TOKEN` if it is exposed.

There is no database migration or disk state to preserve:

```bash
# Pull the latest image and recreate the container
docker compose pull
docker compose up -d --remove-orphans
```

To verify the updated version:
```bash
curl -s http://127.0.0.1:7070/api/healthz
# Returns: {"status":"ok","version":"2.1","auth_required":false}
```
