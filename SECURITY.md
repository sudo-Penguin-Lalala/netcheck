# NetCheck Security

Security controls and threat model for NetCheck v2.1. Read this before exposing NetCheck beyond a trusted LAN.

---

## 1. Vulnerability Reporting

Please report security issues through **GitHub Private Security Advisories**. Do not post unpatched vulnerabilities in public issues or discussions. 

---

## 2. Threat Model & Assumptions

NetCheck provides network diagnostic tools for system administrators and homelab operators. The threat model accounts for four primary risks:

1. **Server-Side Request Forgery (SSRF):** Diagnostic tools take hostnames and IPs from user input. Without strict controls, an attacker could use NetCheck as a proxy to probe private internal subnets, cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`), or loopback services.
2. **DNS Rebinding (TOCTOU):** An attacker controls a malicious DNS server that returns a public IP during initial validation, then returns `127.0.0.1` when the socket connection is made.
3. **Cache Poisoning & Upstream DoS:** Attackers spam domain queries to trigger hundreds of concurrent outbound WHOIS socket connections or poison local caches with bogus records.
4. **Header Spoofing & Abuse:** Attackers forge `X-Forwarded-For` or `CF-Connecting-IP` to bypass rate limits or poison client IP displays.

---

## 3. Controls

### Tri-State Target Policy (`TARGET_POLICY`)
Target policy controls outbound diagnostics:
- **`TARGET_POLICY=public` (Default):** Private, loopback, link-local, CGNAT, transition, and cloud metadata targets are blocked.
- **`TARGET_POLICY=homelab`:** Allows private targets only for tools that execute locally (port check, DNS with a local resolver, reverse DNS). Private targets on Globalping tools (ping/traceroute/MTR/SSL/HTTP) are rejected: a remote probe cannot reach your LAN, and internal names/IPs must not leave your network. Permitted private ranges for local tools: RFC 1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), ULA (`fc00::/7`), and CGNAT (`100.64.0.0/10` for Tailscale / mesh VPNs). **Permanently blocked:** invalid addresses or non-empty IPv6 Zone IDs, Loopback (`127.0.0.0/8`, `::1/128`), Unspecified (`0.0.0.0/8`, `::/128`), Multicast (`224.0.0.0/4`, `ff00::/8`), Link-Local (`169.254.0.0/16` incl. AWS/GCP IMDS `169.254.169.254`, `fe80::/10`), deprecated Site-Local IPv6 (`fec0::/10`), AWS IMDSv2 (`fd00:ec2::254/128`), Alibaba Cloud IMDS (`100.100.100.200/32`), Azure WireServer (`168.63.129.16/32`), IPv6 Documentation (`2001:db8::/32`), IPv6 Discard (`100::/64`), and IPv6 transition/NAT64-encapsulated addresses resolving to any permanently blocked IPv4 range.
- **`TARGET_POLICY=unrestricted`:** Disables outbound SSRF filters. Kept for isolated testing; logs a `[WARN]` at startup. Your responsibility; never deploy on public networks.
- **Backward Compatibility Bridge:** Legacy configurations setting `ALLOW_PRIVATE_TARGETS=1` automatically map to `TARGET_POLICY=homelab` (never `unrestricted`) with a logged deprecation warning.

### Custom Loose IPv4 Parser & SSRF Evasion Defense
Standard Go `netip.ParseAddr` strictly expects standard decimal dotted-quad notation (e.g. `127.0.0.1`). If an attacker passes non-standard IPv4 representations (such as octal `0177.0.0.1`, hex octets `0x7f.0.0.1`, 32-bit DWORD integers `2130706433` or `0x7f000001`, or short-form notation `127.1`), naive validators fail to parse them as IPs and fall back to treating them as hostnames.

NetCheck defeats this with a custom `ParseLooseIPv4` engine:
- Intercepts all legacy and loose IPv4 notations (octal, hex, DWORD, mixed-radix).
- Canonicalizes them into standard 32-bit addresses.
- Filters them through `IsRestrictedIP`, enforcing permanent and policy-governed blocks.
- Hostname validation enforces RFC 1123 Section 2.1: **the rightmost label (TLD) can never be all-numeric**, preventing numeric IP formats from masquerading as hostnames.

### IPv6 transition addresses
IPv6 transition encapsulation can tunnel private addresses past naive prefix matchers. NetCheck extracts and checks the underlying IPv4 payloads:
- **Teredo (`2001:0000::/32`):** Inverts client IPv4 address bytes with bitwise NOT (`^0xFFFFFFFF`) per RFC 4380. NetCheck un-XORs client and server bytes before security evaluation.
- **6to4 (`2002::/16`):** Extracts embedded IPv4 addresses from octets 2-5 and inspects them against restricted CIDRs.
- **ISATAP (`*::0:5efe:x.x.x.x` / `*::200:5efe:x.x.x.x`):** Extracts embedded IPv4 from octets 12-15.
- **SIIT (`::ffff:0:0:0/96`):** Blocked unconditionally in `TARGET_POLICY=public`; in `TARGET_POLICY=homelab`, extracts the embedded IPv4 from octets 12-15 and checks against permanent blocks.
- **Standard NAT64 (`64:ff9b::/96`):** Extracts embedded IPv4 from octets 12-15 per RFC 6052.
- **Local-Use NAT64 (`64:ff9b:1::/48`):** Defined in RFC 8215. In `TARGET_POLICY=public` mode, this prefix is blocked unconditionally. In `TARGET_POLICY=homelab` mode, NetCheck extracts the embedded IPv4 across RFC 6052 prefix lengths and strictly validates it against permanent blocks (IMDS, loopback, link-local).
- **Discard Prefix (`100::/64`):** Permanently blocked across both `public` and `homelab` policies per RFC 6666 (plus IPv6 Benchmarking `2001:2::/48`, ORCHID `2001:10::/28`, ORCHIDv2 `2001:20::/28`, and 6bone `3ffe::/16` blocked under `public`).

### Validated-IP dialing (`SSRFDialContext`)
To prevent Time-of-Check to Time-of-Use (TOCTOU) DNS rebinding:
1. `SSRFDialContext` resolves the hostname directly on outbound requests.
2. **Fail-Closed RRset Rule:** If **any** returned IP in a multi-record DNS response falls inside a private or restricted subnet, the connection fails closed immediately.
3. If safe, it dials the validated IP address directly on the socket, bypassing secondary hostname lookups.
4. For custom DNS resolvers in `validateResolverSecurity`, NetCheck resolves the domain, confirms all resolved IPs are safe, and returns the pinned IP literal (`net.JoinHostPort(ip, port)`) under `public`/`homelab` policies (`unrestricted` dials the configured host directly). The DNS client dials this pinned IP directly when pinned.

### Client-Side Dual-Stack IP Detection & Privacy Boundary
NetCheck runs a client-side dual-stack detection routine (`https://ipv4.icanhazip.com` and `https://ipv6.icanhazip.com`, falling back to `ipify.org`) in the browser.
- **Architectural Rationale:** An HTTP request between the client browser and the NetCheck server is bound to whichever single transport (IPv4 or IPv6) the network negotiated. To detect dual-stack availability, IPv6 connectivity, and split-tunnel VPN leaks (where IPv6 bypasses a VPN tunnel), the browser must independently query IPv4-only and IPv6-only endpoints.
- **Data Protection:** No tracking identifiers, cookies, or telemetry. The egress endpoints (`icanhazip.com`/`ipify.org`) see your browser's IP; that is how the check works.

### IPv4-Mapped IPv6 Unmapping
Attackers frequently submit dual-stack mapped addresses like `::ffff:127.0.0.1` or `::ffff:192.168.1.1` to bypass naive IPv6 prefix filters. NetCheck calls `.Unmap()` on all `netip.Addr` structures before running security checks, stripping the IPv6 prefix down to pure IPv4.

### WHOIS caching and deadlines
1. **Singleflight Concurrency Barrier:** Outbound WHOIS lookups are wrapped in a `singleflight.Group`. If 50 users query `example.com` simultaneously, only one upstream query runs; the other 49 callers wait on the single result.
2. **Dedicated Timeouts:** RDAP runs under an independent 5-second context. If RDAP hangs or times out, the port-43 Raw WHOIS query gets its own fresh 7-second context rather than inheriting an expired deadline.
3. **Negative caching:** Failed lookups are negative-cached briefly (5 minutes) to avoid hammering upstreams.
4. **Non-200 Body Drain:** When an RDAP server returns 429 or 500, NetCheck drains up to 4,096 bytes before closing `resp.Body`, preserving HTTP transport keep-alive socket reuse.

### Auth failure limiting
When `AUTH_TOKEN` is set, failed attempts are tracked in a fixed-size strike table keyed by client IP. Once an IP reaches 15 failures in the 60-second sliding window, all subsequent requests from that IP (including valid tokens) receive `429` with `Retry-After: 60` until the window decays. Token comparison uses constant-time SHA-256 verification.

### Proxy headers and rate limiting
- `CF-Connecting-IP`, `X-Forwarded-For`, and `X-Real-IP` are only inspected if the direct TCP peer connection matches a subnet in `TRUSTED_PROXIES`.
- Direct connections from untrusted public IPs cannot inject spoofed client addresses; NetCheck discards the fake headers and uses the physical socket IP. Setting `TRUSTED_PROXIES=none` explicitly disables header trust.
- Rate limiting runs on an in-memory token bucket (`golang.org/x/time/rate`) defaulting to 60 req/min with a burst of 20 per client IP (configurable via `RATE_LIMIT_RPM` and `RATE_LIMIT_BURST`).
- Active client limiters are tracked in a bounded in-memory LRU cache with TTL cleanup.

### Request, share-link, and upstream controls
- **Strict JSON:** API POSTs require `Content-Type: application/json` (`415` otherwise); unknown fields and trailing data are rejected, so cross-site form posts cannot trigger probes.
- **Globalping concurrency cap:** At most 6 Globalping measurements run concurrently; excess requests get an instant `429` instead of piling up upstream.
- **Upstream public boundary:** Server-chosen fetches (Globalping, WHOIS/RDAP, geo) always dial under the public target policy (except `unrestricted`), so `homelab` never widens them to the LAN; redirects and WHOIS referrals are re-checked the same way.
- **Headers echo redaction:** `/api/headers` shows every header received but redacts secret-like values (`Authorization`, `Cookie`, `Api-Key`, `Cf-Access-*`, ... as `REDACTED`); `Referer` query/fragment/userinfo/secret path segments are redacted too.
- **Share links:** Populate-only (nothing runs until Run is clicked), secrets are scrubbed from the address bar/history for every tool, and dialog parameters (`?dialog=token`, `#token`) are inert.
- **Loud misconfiguration:** Forwarded headers from an untrusted peer log a warning (with the exact `TRUSTED_PROXIES=` fix) repeating at most every 10 minutes while it persists; startup warns when `AUTH_TOKEN` is unset. The permanently-blocked ranges above are enforced by `IsRestrictedIP`/`IsRestrictedIPWithPolicy` in `internal/engine/ssrf.go`, which is the source of truth if this list and the code ever disagree.

### Stateless Scratch Container Isolation
The production image runs `FROM scratch`:
- **Read-Only Root:** Container runs with `read_only: true`.
- **Capabilities dropped:** Runs with `cap_drop: [ALL]`.
- **Unprivileged User:** Executes as UID `10001` (`netcheck`).
- **No Binaries on Disk:** No shell (`/bin/sh`, `/bin/bash`), no package managers (`apk`, `apt`), no interpreters (no Python), and no local disk state.

---

## 4. Configuration Controls Summary

| Control | Parameter | Default | Effect |
| :--- | :--- | :--- | :--- |
| **API Auth** | `AUTH_TOKEN` | Unset | Optional, not forced. When set, requires `Authorization: Bearer <token>` on `/api/*` routes (except `/api/healthz`). Recommended if reachable by untrusted users. |
| **Target Policy** | `TARGET_POLICY` | `public` | `public` blocks private/loopback/IMDS. `homelab` allows private targets only for local tools (port/DNS/rDNS); Globalping tools reject them. `unrestricted` disables SSRF filtering (isolated testing only). |
| **Legacy SSRF Bridge** | `ALLOW_PRIVATE_TARGETS` | `0` | Deprecated bridge. Setting `1` maps automatically to `TARGET_POLICY=homelab`. |
| **Raw WHOIS Control** | `DISABLE_RAW_WHOIS` | `0` | Disables outbound TCP port 43 WHOIS queries (`1` to disable, `0` to permit). |
| **Proxy Trust** | `TRUSTED_PROXIES` | Empty (fail-closed) | Only peers in these subnets can forward client IP headers. |
| **Cloudflare Header** | `TRUST_CF_HEADER` | `0` | Set to `1` to trust `CF-Connecting-IP` from peers matching `TRUSTED_PROXIES`. |
| **Rate Limit** | `RATE_LIMIT_RPM` | `60` | Token-bucket rate limit (req/min). Set `0` or `off` to disable. |
| **Rate Burst** | `RATE_LIMIT_BURST` | `20` | Maximum burst capacity allowed above steady-state rate. |
| **CORS Policy** | `ALLOWED_ORIGINS` | Empty | Exact-match origin list. Empty enforces same-origin. |
| **Port Binding** | `PORT` | `7070` | Port for the HTTP listener. |
| **Shutdown Timeout** | `SHUTDOWN_TIMEOUT` | `15s` | Graceful HTTP shutdown deadline before forcing socket termination. |
| **Version String** | `NETCHECK_VERSION` | `2.1` | Custom version string sent in outbound `User-Agent` and `/api/healthz`. |

---

## 5. Security Checklist Before Public Exposure

- [ ] Decide the bind: compose default `7070:7070` binds all interfaces (LAN, and internet if your firewall/router allows). Use `127.0.0.1:7070:7070` for reverse-proxy-only access.
- [ ] Set `AUTH_TOKEN` to a random token (e.g. `openssl rand -hex 32`) if anyone untrusted can reach the instance. Optional on a trusted LAN.
- [ ] Confirm `TARGET_POLICY=public` (or legacy `ALLOW_PRIVATE_TARGETS=0`) to block SSRF against internal subnets and cloud metadata.
- [ ] Set `TRUSTED_PROXIES` to your specific reverse proxy IP or Cloudflare CIDRs (never use wildcards). Set `TRUST_CF_HEADER=1` only behind Cloudflare Tunnel/CDN.
- [ ] Run the container with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.
