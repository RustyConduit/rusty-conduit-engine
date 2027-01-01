# src/upstream

## Purpose
Upstream dialer and proxy-chaining layer: every outbound connection goes through an `UpstreamDialer` that returns an `UpstreamStream`.

## Ownership
Owns code under `src/upstream/`. Profile types and the `RoutingState` that builds dialers live in ../routing.rs. Plain TCP dialing helpers live in ../net.rs.

## Local Contracts
- Every outbound connection goes through an `UpstreamDialer`. Never dial around this layer from the protocol engines.
- `direct` resolves through the OS/Tokio resolver on every dial: no DNS cache, no pooling. Hostnames routed to a proxy are always sent unresolved.
- `direct` checks every address it would connect to against `DialerOptions::self_loop_guard` and refuses the proxy's own listeners with `AccessDenied`. `ProfileRegistry` keeps the guard its dialers were built with.
- `block` returns a typed `RouteBlocked` error with no DNS or network I/O.
- `FailoverDialer` advances only on a TCP connect or proxy handshake failure. `RouteBlocked`, a destination-filter denial (`AccessDenied`), and `io::ErrorKind::InvalidInput` stop the chain at once and are returned unchanged (`stops_failover`): another entry could bypass the refusal.
- Target hosts go through `validate_target_host` / `validate_target` before they are written into a raw `CONNECT` request; the `http`/`https` dialer refuses a bad host or port 0 with `InvalidInput` before contacting the proxy. The SOCKS server parsers use the same checks. An IPv4 address not written as four plain decimal octets is a bad host (`is_non_canonical_ipv4`, also used by the HTTP target parsers). The error never quotes the host.
- Passive failover cooldown: in a multi-entry chain, a profile whose dial failed is skipped for the registry's cooldown (`DEFAULT_FAILOVER_COOLDOWN`, 3 s; `ProfileRegistry::with_failover_cooldown`, `Duration::ZERO` disables) while another entry is not cooling; one dial probes it after expiry and success clears the mark. Skipped entries are still tried last, so the cooldown alone never fails a dial. Errors that stop the chain never mark a profile. The marks are per-profile failure timestamps, not a connection or DNS cache.
- `with_timeout` takes its error context as a closure, evaluated only on timeout.
- `https` proxies use `tokio-rustls` (`ring` provider) verified with `rustls-platform-verifier` unless custom trust anchors or `tls_insecure_skip_verify` are set.
- Credentials never appear in `Debug` output, logs, or error strings, and the copies dialers keep or write are `Zeroizing`.
- External dialers are API-only: the `external` profile type cannot be declared in a config file.

## Feature Map
- **Dialer trait, streams, errors, failover, registry** — `UpstreamDialer`, `UpstreamStream` (vectored writes), `DialError`, `dialer_for_profile`, `ProfileRegistry` (failover cooldown), `FailoverDialer`, target validation, external-dialer plumbing. Start: `mod.rs`.
- **`direct` dialer** — OS-resolver connect (Happy Eyeballs across multiple addresses) with `TCP_NODELAY`, keepalive, the destination filter checked through `CompiledFilter`, and the self-loop guard. Start: `direct.rs`. Files: `../net.rs`.
- **`block` dialer** — refuses without touching DNS or the network. Start: `block.rs`.
- **`http`/`https` `CONNECT` dialer** — `CONNECT` tunnel client with optional Basic auth and TLS to the proxy. Start: `http.rs`.
- **`socks5` dialer** — RFC 1928 client with optional RFC 1929 auth and remote DNS. Start: `socks5.rs`.
- **`socks4a` dialer** — SOCKS4a client with remote DNS. Start: `socks4a.rs`.

## Child DOX Index
- (none)
