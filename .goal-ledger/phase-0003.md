# phase-0003 — Fix FailoverDialer AccessDenied, `<local>` IPv6, IpNet, and WebGuard fragmentation (F-21, F-22, F-07, F-30)

- Status: done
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
1. [done] In `FailoverDialer::dial` (`src/upstream/mod.rs:805-822`), return `Err(e)` immediately when `is_route_blocked(&e) || crate::filter::is_access_denied(&e) || e.kind() == io::ErrorKind::InvalidInput` (preventing failover past filter denials or putting healthy proxies on cooldown for invalid client targets) — done when: unit tests with a 2-entry failover chain prove entry 1 is never dialed and no cooldown is recorded when entry 0 returns `AccessDenied` or `InvalidInput`, and the returned error preserves `filter::is_access_denied` / `InvalidInput`.
2. [done] Fix `BypassPattern::Local` (`src/router/condition.rs:789-793`) so `!ctx.host.contains('.')` applies only when `ctx.ip.is_none() && !ctx.host.contains(':')` — done when: unit tests verify `2606:4700:4700::1111` and `2001:db8::1` do NOT match `<local>`, while `127.0.0.1`, `::1`, `localhost`, and `intranet` still match `<local>`.
3. [done] Update `IpNet::contains` (`src/router/condition.rs:365-374`) to match `FilterRule::matches_ip` (`src/filter.rs:64-73`): check both raw `ip` and `canonical_ip(ip)` against `self.addr`/`self.prefix` (first verify no existing test intentionally asserts `::/0` excludes `::ffff:127.0.0.1`) — done when: a unit test confirms `::/0` matches `::ffff:127.0.0.1` and `127.0.0.0/8` still matches `::ffff:127.0.0.1`.
4. [done] Harden `src/socks/web_guard.rs` and `src/socks/mod.rs` (`guarded_first_chunk`) by adding `b"PRI "` to `HTTP_METHOD_PREFIXES`, classifying partial TLS ClientHello prefixes (`chunk[0] == 0x16` with `len < 6` where present bytes match `chunk[1] == 0x03`) as `TlsHello::Truncated`, and looping in `guarded_first_chunk` (bounded by a 200 ms deadline from first client byte and `GUARD_BUF_SIZE`, while continuing to forward upstream-to-client bytes concurrently in `tokio::select!`) whenever a default `RelayGuard::needs_more(&self, target, chunk) -> bool` method (default `false`, implemented for `WebGuard`) indicates the client bytes are still an incomplete HTTP method prefix or incomplete TLS ClientHello record — done when: tests prove 1-byte-at-a-time HTTP, 1-to-5-byte fragmented TLS ClientHello on port 443 and non-443 with `http/1.1` ALPN, and `PRI * HTTP/2.0\r\n` are blocked, while server-speaks-first protocols and `"SSH-2.0-..."` are allowed without delaying upstream banners.
5. [done] Run phase verification across default and `--no-default-features` — done when: every command in `## Verify` exits 0.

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
- sub-task 1: `FailoverDialer::dial` returns route blocks, filter denials, and `InvalidInput` unchanged at once, through the new private `stops_failover`
- sub-task 2: `<local>` matches a dot-less host only when it is no IP literal and has no colon; module and variant docs say hostnames
- sub-task 3: `IpNet::contains` checks the raw and the canonical address, like `FilterRule::matches_ip`; no existing test pinned the old answer. Finding for the planner: `MatchContext::new` canonicalizes IP literals before `contains` is called, so a `cidr = "::/0"` *rule* still does not match a `::ffff:127.0.0.1` target
- sub-task 4: `RelayGuard::needs_more` is a default method (`false`), so the trait stays backwards-compatible; `guarded_first_chunk` collects client bytes until it returns `false`, EOF, 200 ms after the first byte, or 16 KiB, then calls `inspect` once; `PRI ` added (the public `HTTP_METHOD_PREFIXES` array grew from 9 to 10 entries)
- sub-task 5: all `## Verify` commands exit 0; no fix-up sub-tasks; sub-task 5 also ran the full CI matrix

## Evidence
- (append-only: command → observed result)
- sub-task 1: `cargo test --locked --lib upstream::` → ok, 32 passed (new: `denied_and_invalid_targets_stop_the_chain_without_cooldown`, `direct_dns_to_blocked_ip_does_not_fail_over`)
- sub-task 2: `cargo test --locked --lib router::condition::` → ok, 22 passed (extended `bypass_local_wildcard_cidr_and_host_port`)
- sub-task 3: `cargo test --locked --lib router::` → ok, 45 passed (new: `ipnet_checks_mapped_ipv6_in_both_forms`); temporary probe test of the rule `cidr = "::/0"` against `::ffff:127.0.0.1` → `false`
- sub-task 4: `cargo test --locked --lib socks::` → ok, 28 passed (9 new tests in `web_guard.rs`)
- sub-task 5: `cargo fmt --check` → exit 0
- verify: `cargo clippy --all-targets --locked -- -D warnings` → exit 0
- verify: `cargo clippy --all-targets --no-default-features --locked -- -D warnings` → exit 0
- verify: `cargo test --locked -- upstream:: router::condition:: socks::` → exit 0, 83 passed
- verify: `cargo test --no-default-features --locked -- upstream:: router::condition:: socks::` → exit 0, 75 passed
- `cargo test --locked` → exit 0, 270 unit and 26 integration tests passed
- `cargo test --no-default-features --locked` → exit 0, 256 unit and 25 integration tests passed
- `cargo clippy --all-targets --all-features --locked -- -D warnings` → exit 0
- `cargo test --all-features --locked` → exit 0, 324 unit and 31 integration tests passed
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked` → exit 0
- `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
- scratch copies with one fix reverted at a time (failover stop, `<local>`, `IpNet::contains`, `needs_more`, upstream forwarding while collecting) → the matching new tests FAILED each time (2, 1, 1, 7, 1)
