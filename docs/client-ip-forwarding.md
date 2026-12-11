# Client-IP forwarding across the BFF

How the end-user's browser IP reaches bunyip-api for logging, rate-limiting,
and audit, and the trusted-proxy config each service needs so the chain works
without trusting spoofable headers.

## The two-hop trust chain

```
browser ── X-Forwarded-For ──▶ Traefik ── X-Forwarded-For ──▶ bunyip-web ── X-Forwarded-For ──▶ bunyip-api
                                (edge)                          (SSR BFF)                          (/v1 API)
```

bunyip-web is a server-rendered BFF: the browser talks only to it (through
Traefik), and it calls bunyip-api server-to-server over the internal network.
Without forwarding, bunyip-api's socket peer on those calls is the bunyip-web
process, so the end-user's IP is lost.

Each hop honours a forwarded IP ONLY from the hop immediately in front of it,
which it identifies by socket peer against its own `TRUSTED_PROXY_CIDR`. Any
other peer is untrusted and its forwarding headers are ignored, so a client
cannot spoof its IP.

1. Traefik terminates TLS and sets `X-Forwarded-For` to the browser IP.
2. bunyip-web (`client_ip::forward_client_ip`, `bunyip-web/src/client_ip.rs`)
   resolves the end-user IP from the inbound `X-Forwarded-For` / `X-Real-IP`
   ONLY when its socket peer (Traefik) is inside bunyip-web's
   `TRUSTED_PROXY_CIDR`. It then sets that single IP as `X-Forwarded-For` on
   every outbound `/v1` call (JSON, streaming, and multipart send paths). When
   the peer is untrusted (or no CIDR is configured) it forwards nothing.
3. bunyip-api (`extract_client_ip`, `crates/bunyip-domain/src/middleware/auth.rs`)
   reads that `X-Forwarded-For` as the external client ONLY when its socket
   peer (bunyip-web) is inside bunyip-api's `TRUSTED_PROXY_CIDR`.

## Required CIDR entries per service

| Service    | Env var                  | Must contain                                                                                                |
| ---------- | ------------------------ | ----------------------------------------------------------------------------------------------------------- |
| bunyip-web | `WEB_TRUSTED_PROXY_CIDR` | the edge proxy (Traefik) address                                                                            |
| bunyip-api | `TRUSTED_PROXY_CIDR`     | bunyip-web's internal address AND the edge proxy address (for direct-to-API paths: SSE, OIDC, external RPs) |

In `compose.yml` both map to the in-container `TRUSTED_PROXY_CIDR`; the `web`
service reads the host-level `WEB_TRUSTED_PROXY_CIDR` and the `api` service the
host-level `TRUSTED_PROXY_CIDR` so the two hops can be set independently. Both
are comma-separated CIDR lists parsed identically on each side; invalid entries
are logged and skipped, and an empty list trusts no forwarding headers.

If bunyip-web's address is omitted from bunyip-api's `TRUSTED_PROXY_CIDR`,
bunyip-api ignores the forwarded IP and SSR-proxied `/v1` requests are
attributed to bunyip-web (the pre- behaviour), which is the safe
default rather than trusting an unverified header.

## Why forward nothing when untrusted

bunyip-web resolves and forwards an IP ONLY when its peer is a trusted proxy; a
direct (untrusted) peer forging `X-Forwarded-For` is not honoured and nothing
is forwarded, so bunyip-api never records a fabricated address. This mirrors
bunyip-api's own spoofing defence.

## Access logs and tracing spans

The same `TRUSTED_PROXY_CIDR`-governed resolution feeds bunyip-api's request
observability, so a single trust decision drives every place a client IP is
recorded:

- The access-log line's leading IP (`bunyip-api/src/access_log.rs`) is
  `extract_client_ip`, not the actix `%a` socket peer. The rest of the line
  (method, path, HTTP version, status, size, referer, user-agent, elapsed) is
  unchanged, so existing log parsing is unaffected.
- The tracing root span's `http.client_ip`
  (`bunyip-api/src/root_span.rs`, `ClientIpRootSpanBuilder`) is
  `extract_client_ip` rather than actix `realip_remote_addr()`, which would
  otherwise trust `X-Forwarded-For` from any peer.

Both honour a forwarded header ONLY when the socket peer is inside
`TRUSTED_PROXY_CIDR`; with the CIDR unset both record the socket peer,
identical to the pre- behaviour, so no config change is needed to
deploy (the shipped `compose.yml` / `compose.dev.yml` set a working default,
see "Default config" below). For access lines and spans to carry the external
client IP,
`TRUSTED_PROXY_CIDR` must include the reverse-proxy address range that fronts
the direct-to-API paths (SSE `/v1/events`, `/oauth2/*`, `/.well-known/*`), the
same range the SSR chain above already requires.

## The audited-login path

A login is audited on the two-hop BFF path (browser -> Traefik -> bunyip-web ->
bunyip-api), so the `audit_logs` row's `actor_ip_address` follows exactly the
rule above: it is the real browser IP only when bunyip-web re-forwards
`X-Forwarded-For` (its peer Traefik is inside `WEB_TRUSTED_PROXY_CIDR`) AND
bunyip-api trusts bunyip-web's container peer (inside `TRUSTED_PROXY_CIDR`). If
either hop is missing, the audited IP is bunyip-web's container address, not the
client - this is the "audit records a Docker IP" symptom. It is a topology /
config condition, not a resolver bug: the same `extract_client_ip` serves every
surface, and auto-ban's direct-to-API endpoints (single hop) resolve correctly
regardless, which is why they can disagree with the audited-login row.

### Verifying

- **At boot:** bunyip-api logs its posture once at startup. With a
  configured CIDR it logs `TRUSTED_PROXY_CIDR set; forwarded client IPs ...
  resolve to the real client`; with none it logs a `WARN` naming the exact
  fallback (audit `actor_ip_address`, access log, per-IP rate limit attributed
  to the bunyip-web peer). A `WARN` on a TLS/BFF deployment is the misconfig.
- **From the data:** sign in through the browser, then read the newest
  `audit_logs` row's `actor_ip_address` (admin Audit Logs, or the query
  below). It should be the browser's public IP, not a `172.16.0.0/12` /
  `10.0.0.0/8` container address.

  ```
  docker exec bunyip-postgres psql --username bunyip --dbname bunyip --command "SELECT actor_ip_address FROM audit_logs WHERE action = 'user_login' ORDER BY created_at DESC LIMIT 1"
  ```

### Default config

`compose.yml` / `compose.dev.yml` default both `TRUSTED_PROXY_CIDR` (api) and
`WEB_TRUSTED_PROXY_CIDR` (web) to `172.16.0.0/12,10.0.0.0/8,192.168.0.0/16`,
which spans the private ranges Docker assigns container and Traefik addresses,
so the two-hop path resolves correctly out of the box. A deployment that
narrows these to specific proxy addresses MUST keep bunyip-web's container
address in bunyip-api's `TRUSTED_PROXY_CIDR`, or audited-login IPs revert to the
bunyip-web peer.
