# phase-0003 — Fix FailoverDialer AccessDenied, `<local>` IPv6, IpNet, and WebGuard fragmentation (F-21, F-22, F-07, F-30)

- Status: ongoing
- Owner: executor
- Depends on: none
- Goal: Stop `FailoverDialer` from failing over past `HostFilter` `AccessDenied`, prevent `<local>` from matching public IPv6 literals, align `IpNet::contains` on IPv4-mapped IPv6, and close short-write TCP fragmentation and `h2c` bypasses in `WebGuard`.
- Done when: All four fixes have unit tests and `cargo test --locked` plus `--no-default-features` pass with zero warnings.
- Pattern to follow: `src/upstream/mod.rs:805` (`is_route_blocked` early return), `src/filter.rs:64-73` (`FilterRule::matches_ip` raw+canonical CIDR check), and `src/socks/web_guard.rs:24-95` (`WebGuard` / `parse_client_hello`).

## Context
- `FailoverDialer::dial` (`src/upstream/mod.rs:805-822`) returns early only for `is_route_blocked(&e)`. On `crate::filter::is_access_denied(&e)` it skips cooldown recording but continues to dial the next profile in the chain (allowing `["direct", "<upstream>"]` to bypass `direct`'s DNS-to-blocked-IP check). Returning early on `is_access_denied(&e)` also preserves the typed `AccessDenied` error so HTTP `403` / SOCKS `0x02` is returned instead of `502` / `0x01`.
- `BypassPattern::Local` (`src/router/condition.rs:789-793`) checks `|| !ctx.host.contains('.')`, which is `true` for every normalized IPv6 literal (`2606:4700:4700::1111`), routing all public IPv6 literals `direct`.
- `IpNet::contains` (`src/router/condition.rs:366-374`) canonicalizes IPv4-mapped IPv6 to IPv4 before checking family, so `::/0` fails to match `::ffff:127.0.0.1` (unlike `FilterRule::matches_ip` in `src/filter.rs:71`).
- `guarded_first_chunk` (`src/socks/mod.rs:437-452`) performs a single `client.read()` and `parse_client_hello` (`src/socks/web_guard.rs:90`) returns `NotClientHello` for `< 6` bytes, letting a 1–5 byte first TCP segment bypass `--socks-block-web` for both HTTP and port-443 HTTPS. `HTTP_METHOD_PREFIXES` also omits `b"PRI "` (`h2c`).
- Critical local contract (`src/socks/DOX.md`): upstream-to-client bytes must NEVER be delayed while accumulating client bytes (server-speaks-first protocols like SSH/SMTP must keep working!).

## Scope
- In: `src/upstream/mod.rs`, `src/router/condition.rs`, `src/socks/mod.rs`, `src/socks/web_guard.rs`
- Out: `src/http/`, `src/mitm/`, `src/import/`, `src/logging.rs`, `Cargo.toml`, `docs/`

## Sub-tasks
1. [ongoing] In `FailoverDialer::dial` (`src/upstream/mod.rs:805-822`), return `Err(e)` immediately when `is_route_blocked(&e) || crate::filter::is_access_denied(&e) || e.kind() == io::ErrorKind::InvalidInput` (preventing failover past filter denials or putting healthy proxies on cooldown for invalid client targets) — done when: unit tests with a 2-entry failover chain prove entry 1 is never dialed and no cooldown is recorded when entry 0 returns `AccessDenied` or `InvalidInput`, and the returned error preserves `filter::is_access_denied` / `InvalidInput`.
2. [todo] Fix `BypassPattern::Local` (`src/router/condition.rs:789-793`) so `!ctx.host.contains('.')` applies only when `ctx.ip.is_none() && !ctx.host.contains(':')` — done when: unit tests verify `2606:4700:4700::1111` and `2001:db8::1` do NOT match `<local>`, while `127.0.0.1`, `::1`, `localhost`, and `intranet` still match `<local>`.
3. [todo] Update `IpNet::contains` (`src/router/condition.rs:365-374`) to match `FilterRule::matches_ip` (`src/filter.rs:64-73`): check both raw `ip` and `canonical_ip(ip)` against `self.addr`/`self.prefix` (first verify no existing test intentionally asserts `::/0` excludes `::ffff:127.0.0.1`) — done when: a unit test confirms `::/0` matches `::ffff:127.0.0.1` and `127.0.0.0/8` still matches `::ffff:127.0.0.1`.
4. [todo] Harden `src/socks/web_guard.rs` and `src/socks/mod.rs` (`guarded_first_chunk`) by adding `b"PRI "` to `HTTP_METHOD_PREFIXES`, classifying partial TLS ClientHello prefixes (`chunk[0] == 0x16` with `len < 6` where present bytes match `chunk[1] == 0x03`) as `TlsHello::Truncated`, and looping in `guarded_first_chunk` (bounded by a 200 ms deadline from first client byte and `GUARD_BUF_SIZE`, while continuing to forward upstream-to-client bytes concurrently in `tokio::select!`) whenever a default `RelayGuard::needs_more(&self, target, chunk) -> bool` method (default `false`, implemented for `WebGuard`) indicates the client bytes are still an incomplete HTTP method prefix or incomplete TLS ClientHello record — done when: tests prove 1-byte-at-a-time HTTP, 1-to-5-byte fragmented TLS ClientHello on port 443 and non-443 with `http/1.1` ALPN, and `PRI * HTTP/2.0\r\n` are blocked, while server-speaks-first protocols and `"SSH-2.0-..."` are allowed without delaying upstream banners.
5. [todo] Run phase verification across default and `--no-default-features` — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --no-default-features --locked -- -D warnings
cargo test --locked -- upstream:: router::condition:: socks::
cargo test --no-default-features --locked -- upstream:: router::condition:: socks::
```

## Escalate when
- An existing test in `src/router/condition.rs` explicitly pins that `IpNet::contains` must NOT match `::ffff:127.0.0.1` against `::/0` → stop, set Status: needs-human — reason: cite the test name and assertion.
- Adding a multi-chunk accumulation helper requires breaking the public `RelayGuard` trait signature (`inspect(&self, target, first_chunk) -> GuardVerdict`) → stop, set Status: needs-human — reason: describe how to keep `RelayGuard` backwards-compatible (e.g., a default trait method `needs_more(&self, target, chunk) -> bool { false }` so external implementors do not break).

## Log
- (append-only, one line per event)

## Evidence
- (append-only: command → observed result)
