# phase-0001 — Validate SOCKS domains and HTTP CONNECT targets (F-14)

- Status: needs-human — reason: sub-task 4 cannot pass as written: both `cargo test ... socks:: upstream::http::` lines in `## Verify` exit 1 with "error: unexpected argument 'upstream::http::' found" because cargo takes one test filter; the same commands with `--` before the filters pass (26 tests each). May the planner correct those two lines to `cargo test --locked -- socks:: upstream::http::` and `cargo test --no-default-features --locked -- socks:: upstream::http::`, and accept the phase?
- Owner: executor
- Depends on: none
- Goal: Reject malformed SOCKS4a/5 domain bytes and ports at parse time and defensively inside HTTP CONNECT upstream dialing so raw framing cannot suffer request/header injection or credential smuggling.
- Done when: `cargo test --locked` and `cargo test --no-default-features --locked` pass with new regression tests covering CRLF, whitespace, NUL, control characters, `/`, `@`, `?`, `#`, invalid bracket syntax, and port 0 on SOCKS4a, SOCKS5, and `HttpConnectDialer`.
- Pattern to follow: `src/http/mod.rs:85-100` (`ConnectTarget::parse` character and port validation)

## Context
- SOCKS5 (`src/socks/v5.rs:94-101`) and SOCKS4a (`src/socks/v4.rs:82-87`) currently accept any non-empty UTF-8 string as `TargetHost::Domain` and allow `port == 0`.
- `HttpConnectDialer::connect` (`src/upstream/http.rs:226`) and `connect_tunnel` (`src/upstream/http.rs:253-271`) interpolate `host_port(host, port)` verbatim into `CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n` immediately before `Proxy-Authorization`, enabling upstream HTTP request/header injection and credential smuggling.
- Keep valid hostnames (including underscores, hyphens, dots, trailing dots, non-ASCII/IDN labels if already supported without control/whitespace/delimiter bytes) and valid IPv4/IPv6 literals working with zero UX impact.

## Scope
- In: `src/socks/v4.rs`, `src/socks/v5.rs`, `src/upstream/mod.rs`, `src/upstream/http.rs`
- Out: `src/http/`, `src/mitm/`, `src/router/`, `src/import/`, `src/logging.rs`, `Cargo.toml`, `docs/`

## Sub-tasks
1. [done] Add a shared target-host/port validator (`validate_target_host` / `validate_socks_domain` in `src/upstream/mod.rs` or `src/socks/mod.rs` accessible to both) that rejects empty hosts, `port == 0`, ASCII control characters (`<= 0x1F` and `0x7F`, including `\r`, `\n`, `\0`), any whitespace, `/`, `@`, `?`, `#`, `\`, and malformed brackets/colons (colons permitted only when the bare host parses as `std::net::Ipv6Addr`) — done when: helper compiles cleanly with `--no-default-features` and default features.
2. [done] Enforce the domain and non-zero port checks in `src/socks/v5.rs` (`read_request`, lines 80-110, returning `RequestError::BadDomain` for bad domain or invalid port/address) and `src/socks/v4.rs` (`read_request`, lines 70-100, rejecting bad SOCKS4a domains and `port == 0`) — done when: unit tests in `v4.rs` and `v5.rs` verify rejection of `\r\n`, spaces, `\0`, `/`, `@`, `?`, `#`, unparsed `:`, and `port == 0` while valid domains/IPv6/IPv4 continue to parse.
3. [done] Enforce the same validation defensively inside `HttpConnectDialer::connect` and `connect_tunnel` in `src/upstream/http.rs` (returning `io::Error::new(io::ErrorKind::InvalidInput, ...)` before writing any bytes to the upstream stream) — done when: unit tests in `src/upstream/http.rs` prove `HttpConnectDialer::connect` and `connect_tunnel` refuse CRLF/whitespace/control/port-0 targets without sending a request.
4. [ongoing] Run phase verification and confirm zero warnings under default, `--no-default-features`, and `--all-features` — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --no-default-features --locked -- -D warnings
cargo test --locked socks:: upstream::http::
cargo test --no-default-features --locked socks:: upstream::http::
```

## Escalate when
- An existing test in the repository intentionally sends `port == 0` or a non-standard SOCKS domain character that contradicts sub-task 1 → stop, set Status: needs-human — reason: name the failing test and exact input so the planner can decide.
- Rejecting `port == 0` requires a new public `RequestError` variant that breaks a public enum match → stop, set Status: needs-human — reason: describe the public API impact on `RequestError`.

## Log
- (append-only, one line per event)
- sub-task 1: added `validate_target_host` and `validate_target` (host plus non-zero port) to `src/upstream/mod.rs`, with a shared test list of bad hosts
- sub-task 2: `read_request` in `v5.rs` and `v4.rs` returns the existing `BadDomain` for malformed domains and for port 0 on `CONNECT`; no new `RequestError` variant, message text reworded
- sub-task 2 choice for review: port 0 is not rejected for BIND / UDP ASSOCIATE, so SOCKS5 UDP ASSOCIATE to 0.0.0.0:0 keeps its documented 0x07 reply instead of changing to 0x01
- sub-task 3: `HttpConnectDialer::connect` checks the target before contacting the proxy; `connect_tunnel` checks the `host:port` string before writing
- sub-task 4: escalated; the two `cargo test` lines in `## Verify` are not valid cargo syntax

## Evidence
- (append-only: command → observed result)
- sub-task 1: `cargo clippy --all-targets --locked -- -D warnings` and the same with `--no-default-features` → exit 0, no warnings
- sub-tasks 2 and 3: `cargo test --locked --lib -- socks:: upstream::` → 49 passed, 0 failed
- verify: `cargo fmt --check` → exit 0
- verify: `cargo clippy --all-targets --locked -- -D warnings` → exit 0
- verify: `cargo clippy --all-targets --no-default-features --locked -- -D warnings` → exit 0
- verify: `cargo test --locked socks:: upstream::http::` → exit 1, error: unexpected argument 'upstream::http::' found
- verify: `cargo test --no-default-features --locked socks:: upstream::http::` → exit 1, same error
- corrected form: `cargo test --locked -- socks:: upstream::http::` → exit 0, 26 passed
- corrected form: `cargo test --no-default-features --locked -- socks:: upstream::http::` → exit 0, 26 passed
- `cargo test --locked` → exit 0, 258 unit and 18 integration tests passed
- `cargo test --no-default-features --locked` → exit 0, 244 unit and 17 integration tests passed
- `cargo clippy --all-targets --all-features --locked -- -D warnings` → exit 0
- `cargo test --all-features --locked` → exit 0, 312 unit and 23 integration tests passed, 1 doc test ignored
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked` → exit 0
- `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
