# phase-0002 — Fix MITM SNI/Host policy confusion and H1 header timeout (F-15, F-25)

- Status: done
- Owner: executor
- Depends on: none
- Goal: Close MITM SNI/decrypted-Host vs CONNECT authority policy bypasses (`AllowInsecureHosts`, `HostFilter`, `Blocklists`, `bypass_hosts`, URL rules, pre-dial leaf signing) and propagate `header_read_timeout` into MITM HTTP/1.1 tunnels.
- Done when: All new unit/integration tests covering `AllowInsecureHosts` target pinning, SNI/Host policy re-checking, `Host` header conflict handling, pre-dial leaf-mint gating, and MITM H1 slowloris timeout pass under `cargo test --locked`.
- Pattern to follow: `src/http/mod.rs:254-258` (HTTP/1.1 `header_read_timeout` wiring), `src/http/forward.rs:214-221` (reconciling `Host` header from URI authority), and `src/http/mitm_tunnel.rs:255-282` (`SelectiveServerCertVerifier`).

## Context
- Currently `mitm_connect` (`src/http/mod.rs:309-340`) checks `HostFilter`, `Blocklists`, and `bypass_hosts` only against the `CONNECT` host (`target.host`).
- `MitmInterceptor::intercept` (`src/http/mitm_tunnel.rs:744-820`) uses `leaf_host = sni.unwrap_or(target.host)` as `server_name` for upstream TLS and for `SelectiveServerCertVerifier::is_insecure_target` (`:255-282`), so a client connecting to `prod.example:443` with SNI `dev.local` (when `dev.local` is in `AllowInsecureHosts`) skips certificate verification for `prod.example`.
- In `PerRequest` mode (`mitm_tunnel.rs:777-820`), `self.cache.get_or_create(&leaf_host)` runs before any route/filter check on `leaf_host`, allowing blocked or `bypass_hosts`-excluded names to mint leaves.
- `forward_h1` (`mitm_tunnel.rs:956-982, 1099-1114`) reads `req.uri().authority()` over `Host` for routing/logging while leaving a conflicting `Host` header intact after rewriting the URI to origin-form; and `serve_h1` (`:1066-1069`) builds `server_http1::Builder::new()` without `.timer(TokioTimer::new()).header_read_timeout(...)`.
- Zero-UX-impact design decision: do NOT blanket-reject all SNI != CONNECT (some CDNs/vhosts rely on it); instead, (1) enforce `AllowInsecureHosts` against `target.host` (the dialed CONNECT authority), not SNI alone, (2) whenever SNI or decrypted request authority differs from `target.host`, re-check `HostFilter`, `Blocklists`, and `host_may_match_url_rules` on that host too (and refuse with `403` / abort handshake if denied), (3) reject leaf minting in `PerRequest` mode if `target.host` or `leaf_host` is denied by filter/blocklists or if `leaf_host` is in `bypass_hosts` (note: once `CONNECT` upgraded into MITM, a mismatched SNI matching `bypass_hosts` must be aborted rather than signing a cert for a bypassed host), and (4) in `forward_h1`, overwrite `Host` from the normalized request authority whenever an absolute-form URI authority is present so routing/logging and origin `Host` always agree.

## Scope
- In: `src/http/mod.rs`, `src/http/mitm_tunnel.rs`, `tests/mitm_counters.rs`, `tests/mitm_h2_upstream_reconnect.rs`
- Out: `src/socks/`, `src/upstream/`, `src/import/`, `src/logging.rs`, `Cargo.toml`, `docs/`

## Sub-tasks
1. [done] Fix `AllowInsecureHosts` in `src/http/mitm_tunnel.rs` so upstream TLS certificate verification skips verification only when the dialed `CONNECT` host (`target.host`) itself matches the `AllowInsecureHosts` rules (and NOT merely because client SNI matched an insecure host); keep `Strict` and `InsecureAll` unchanged — done when: a test verifies `CONNECT strict.example:443` with SNI `insecure.example` (where only `insecure.example` is in `AllowInsecureHosts`) still performs strict cert verification and fails on an untrusted cert.
2. [done] In `MitmInterceptor::intercept` (`src/http/mitm_tunnel.rs:744-825`), when `sni` is present and differs from `target.host` (normalized case-insensitively without trailing dot): (a) check `route` (`HostFilter` + `Blocklists`) for `leaf_host` and abort if denied; (b) if `self.should_bypass(&leaf_host)` is true, abort the handshake instead of signing a leaf for a bypassed host; (c) set `per_request = host_may_match_url_rules(..., &target.host, ...) || host_may_match_url_rules(..., &leaf_host, ...)` — done when: unit/integration tests verify blocked SNI and bypassed SNI are rejected before leaf generation, and URL-rule-matched SNI enables per-request routing.
3. [done] In `MitmInterceptor::intercept` `PerRequest` mode (`:777-825`), validate `dialer.route(None)` (or check filter + blocklists on `target.host` and `leaf_host`) before calling `self.cache.get_or_create(&leaf_host)` so a denied host never triggers leaf keygen/caching — done when: a test proves a blocked host in `PerRequest` mode fails without inserting into `CertCache`.
4. [done] In `Session::forward_h1` and `Session::forward_h2` (`src/http/mitm_tunnel.rs:956-1140`), extract the host from the decrypted request authority (`authority`) and, if it differs from `self.dialer.target.host`, verify it against `HostFilter` and `Blocklists` (returning `403` on denial) and pass the decrypted authority host to `Dialer::route` (or check both); in `forward_h1`, when `req.uri().authority()` is present, overwrite the `Host` header with that authority so conflicting `Host` headers cannot reach the origin — done when: tests confirm decrypted `Host: blocked.example` over `CONNECT allowed.example:443` returns `403`, and absolute-form URI + conflicting `Host` header forwards the routed authority as `Host`.
5. [done] Propagate `HttpProxy::header_read_timeout` (`Option<Duration>`) through `MitmConnect` into `Session` and apply `.timer(TokioTimer::new()).header_read_timeout(t)` in `Session::serve_h1` (`src/http/mitm_tunnel.rs:1066-1069`) — done when: a test with a short `header_read_timeout` proves a silent post-TLS-handshake HTTP/1.1 client inside MITM is disconnected.
6. [done] Run phase verification across all feature flags — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --no-default-features --locked -- -D warnings
cargo test --locked http::
cargo test --locked --test mitm_counters --test mitm_h2_upstream_reconnect
cargo test --no-default-features --locked http::
```

## Escalate when
- `UpstreamTlsPool` caching per `AllowInsecureHosts` requires a public API signature change on `MitmState` or `MitmInterceptor` → stop, set Status: needs-human — reason: describe the public method affected and proposed internal approach (e.g. selecting between strict/insecure cached `ClientConfig` per `target.host` inside `Dialer::connect` rather than changing `ServerCertVerifier`).
- Any existing MITM test breaks due to SNI/Host normalization edge cases → stop, set Status: needs-human — reason: name the test and observed failure.

## Log
- (append-only, one line per event)
- sub-tasks 1-5 were written in one edit of `src/http/mitm_tunnel.rs` and tested together, not one at a time; statuses were updated at the end
- sub-task 1: the verifier judges the dialed `CONNECT` host through a task-local (`DIALED_HOST`) set around the upstream handshake, no public signature changed; outside a MITM dial it still judges the server name
- sub-task 1: TLS resumption is off when SNI and target differ, because a session stored under the SNI of an unverified host let a strict target skip verification
- sub-task 2: an SNI that differs from the target is refused (403 record, connection closed) when filter, blocklists, or `bypass_hosts` match it; URL rules matching it turn on per-request routing
- sub-task 3: with per-request routing the target is checked again before the leaf is signed
- sub-task 4: a differing decrypted authority is checked on HTTP/1.1 and HTTP/2; `Host` sent to an HTTP/1.1 origin is always the routed authority, without userinfo
- sub-task 4 choice for review: both hosts are checked; the target's decision still dials, and a `block` decision for the named host wins when URL rules are evaluated
- sub-task 5: `header_read_timeout` is passed through `MitmConnect` and `Session` to the decrypted HTTP/1.1 server
- sub-task 6: every `## Verify` command exits 0; no fix-up sub-tasks were needed

## Evidence
- (append-only: command → observed result)
- sub-task 1: `insecure_hosts_match_the_connect_target_not_the_sni` in `tests/mitm_counters.rs` → ok
- sub-task 2: `denied_or_bypassed_sni_is_refused_before_a_leaf_is_signed`, `url_rules_apply_to_sni_and_decrypted_authority` → ok
- sub-task 3: `target_denied_after_connect_gets_no_leaf_with_url_rules` → ok (`CertCache` stays empty)
- sub-task 4: `denied_decrypted_host_gets_403`, `origin_host_header_is_the_routed_authority`, and `h2_refuses_denied_authority` in `tests/mitm_h2_upstream_reconnect.rs` → ok
- sub-task 5: `header_read_timeout_closes_silent_decrypted_clients` → ok
- the new tests against the old `src/http/` in a scratch copy → all 8 FAILED, the 10 existing tests passed
- the sub-task 1 test with only the resumption guard removed (scratch copy) → FAILED
- verify: `cargo fmt --check` → exit 0
- verify: `cargo clippy --all-targets --locked -- -D warnings` → exit 0
- verify: `cargo clippy --all-targets --no-default-features --locked -- -D warnings` → exit 0
- verify: `cargo test --locked http::` → exit 0, 30 passed
- verify: `cargo test --locked --test mitm_counters --test mitm_h2_upstream_reconnect` → exit 0, 11 and 7 passed
- verify: `cargo test --no-default-features --locked http::` → exit 0, 30 passed
- `cargo test --locked` → exit 0, 258 unit and 26 integration tests passed
- `cargo test --no-default-features --locked` → exit 0, 244 unit and 25 integration tests passed
- `cargo clippy --all-targets --all-features --locked -- -D warnings` → exit 0
- `cargo test --all-features --locked` → exit 0, 312 unit and 31 integration tests passed, 1 doc test ignored
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked` → exit 0
- `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
