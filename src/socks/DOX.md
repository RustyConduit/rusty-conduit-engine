# src/socks

## Purpose
SOCKS4/4a/5 server engine wired to the Auto Switch router, plus the relay-guard hook used for SOCKS web blocking.

## Ownership
Owns code under `src/socks/`. Routing decisions come from ../router and ../routing.rs. Dialing belongs to ../upstream.

## Local Contracts
- Only TCP `CONNECT` is supported (IPv4, IPv6, domain). The SOCKS4 user ID is metadata only, never a credential.
- Without `SocksProxy::with_auth`, SOCKS5 accepts only the No-Auth method. With it, SOCKS5 accepts only username/password (RFC 1929), and SOCKS4/4a requests are refused with `0x5B` before routing. Refusals are logged with the status `no_acceptable_auth`, `auth_failed`, or `auth_required` (SOCKS4).
- A malformed domain (`upstream::validate_target_host`: empty, control characters, whitespace, URL delimiters, stray brackets or colons, IPv6 zone IDs, IPv4 addresses not written as four plain decimal octets), or port 0 on a `CONNECT`, is `RequestError::BadDomain` (SOCKS5 `0x01`, SOCKS4 `0x5B`) and is never routed. Port 0 stays valid for other commands, so they still get their "command not supported" reply.
- Every request is routed with `inbound = socks`, no scheme, and no URL. Hostnames routed to a proxy upstream are forwarded unresolved.
- A `block` route or filter denial answers SOCKS5 `0x02` or SOCKS4 `0x5B`. Other reply codes follow `v4.rs` and `v5.rs`.
- A `RelayGuard` inspects the client's first bytes once. While `RelayGuard::needs_more` returns `true` (default `false`), the relay adds further client bytes to them, until the client stops sending, 200 ms after the first byte (`GUARD_MORE_TIMEOUT`), or 16 KiB (`GUARD_BUF_SIZE`). `needs_more` may answer `true` only for prefixes of what the guard looks for. Upstream-to-client bytes are never delayed, also while client bytes are held, so server-speaks-first protocols keep working.
- Every session emits one `SocksLogRecord` with `rule`, `profile`, and the redacted `upstream`, and updates the traffic counters.

## Feature Map
- **SOCKS session engine** — `SocksProxy`: handshake dispatch, routing, failover dialing, relay, guard hook, and logging. Start: `mod.rs`.
- **SOCKS4/4a protocol** — request parsing and replies. Start: `v4.rs`.
- **SOCKS5 protocol** — RFC 1928 greeting (No-Auth, or RFC 1929 username/password when authentication is set), request parsing, and reply codes. Start: `v5.rs`.
- **SOCKS web blocking** — `WebGuard` blocks plaintext HTTP (the HTTP/2 preface included) and HTTPS `ClientHello`s over SOCKS, also when they arrive in fragments (`--socks-block-web`). Start: `web_guard.rs`.

## Child DOX Index
- (none)
