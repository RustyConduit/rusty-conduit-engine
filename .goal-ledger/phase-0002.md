# phase-0002 — Blocklist policy enforced by the router

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: Add `BlocklistPolicy` (one proxy's view of the shared lists) and make the router refuse hosts it blocks, so HTTP, HTTPS, SOCKS and MITM requests are all covered.
- Done when: every command in `## Verify` exits 0.
- Pattern to follow: src/router/mod.rs:434 (where the global filter is checked) and src/router/mod.rs:958 (`global_filter_runs_first`, the test to imitate)

## Context
The policy carries its own exceptions, because `rusty-conduit` gives its allow/block filter to the direct dialer and not to the router. The router checks every request's host once, before any dial, so the dialers need no change.
Today `HostFilter::from_lists` turns allow rules without block rules into an allowlist that denies everything else. For a configuration that uses blocklists, allow rules are only exceptions, even when a list is empty or not loaded yet. The new constructor below encodes that; `from_lists` itself must not change.
Order for a request: the existing filter first, then the blocklists, then routing rules.

Public API, exactly:

```rust
// src/blocklist.rs
/// Called for each refused request with the host and the names of the lists that block it.
/// Runs on the request path: it must return quickly and never block.
pub type BlockObserver = Arc<dyn Fn(&str, &[&str]) + Send + Sync>;

#[derive(Clone)]
pub struct BlocklistPolicy { /* private: Arc<Blocklists>, mask: u32, allow: Vec<FilterRule>, its DomainIndex, Option<BlockObserver> */ }
impl BlocklistPolicy {
    /// Every list in `lists`.
    pub fn all(lists: Arc<Blocklists>) -> Self;
    /// Only the named lists.
    pub fn new<S: AsRef<str>>(lists: Arc<Blocklists>, selected: &[S]) -> Result<Self, BlocklistError>;
    /// Hosts matching these rules are never blocked by a list. IP and CIDR rules have no effect here.
    pub fn with_exceptions(self, allow: Vec<FilterRule>) -> Self;
    pub fn with_observer(self, observer: BlockObserver) -> Self;
    pub fn lists(&self) -> &Arc<Blocklists>;
    /// Names of the selected lists that block `host`; empty when it is allowed. Never calls the observer.
    pub fn blocked_by(&self, host: &str) -> Vec<&str>;
    /// `Err` when a selected list blocks `host`; calls the observer.
    pub fn check_host(&self, host: &str) -> Result<(), AccessDenied>;
}

// src/filter.rs, impl HostFilter
/// Like [`Self::from_lists`], for a configuration that also uses blocklists: `allow` then only
/// holds exceptions, so without `block` rules there is no filter (never an allowlist).
pub fn from_lists_with_blocklists(allow: Vec<FilterRule>, block: Vec<FilterRule>) -> Option<Self>;

// src/routing.rs, struct RoutingInput
/// Blocklists checked on every request's host after `filter` (`None` = none).
pub blocklists: Option<BlocklistPolicy>,
```

The denial text is `destination {host} is blocklisted by {names}` with the names joined by `, `. `RoutingInput` derives `Debug`, `PartialEq` and `Eq`, so implement them for `BlocklistPolicy` by hand: equal means the same `Arc<Blocklists>` (`Arc::ptr_eq`), mask, and `allow` rules, and either no observer on both sides or the same observer (`Arc::ptr_eq`). `Debug` prints the selected list names, the number of exceptions, and whether an observer is set.

## Scope
- In: `src/blocklist.rs`, `src/filter.rs` (the new constructor, its tests, and `pub(crate)` on `DomainIndex` and its methods), `src/routing.rs` (the new field, its default, and tests), `src/router/mod.rs` (field, compile, check, module doc, tests), `tests/blocklists.rs` (new)
- Out: `src/net.rs`, `src/upstream/`, `src/http/`, `src/socks/`, `src/reverse.rs`, `src/cli_support/`, `docs/`, every `DOX.md`

## Sub-tasks
1. [done] Add `BlocklistPolicy` and `BlockObserver` to `src/blocklist.rs` (and remove the `#[allow(dead_code)]` on `Blocklists::lookup`, which it now uses) and `HostFilter::from_lists_with_blocklists` to `src/filter.rs`, with unit tests: `all` and `new` select the right lists; `new` with an unknown name gives `UnknownList`; an exception `*.example.com` allows `a.example.com` but not `example.com`, and an exception `example.com` allows only `example.com`; the observer gets the host and list names exactly once per refused `check_host` and never from `blocked_by`; the equality rules above; the constructor returns `None` for allow-only and equals `from_lists` when `block` is not empty — done when: `cargo test --locked blocklist:: && cargo test --locked filter::` exits 0.
2. [done] Add `blocklists` to `RoutingInput` (default `None`) and to `Router`; in `Router::route_with`, right after the `self.filter` check, call `check_host(&host)?` on it; extend the numbered list in the `src/router/mod.rs` module doc — done when: `cargo check --all-features --all-targets --locked` exits 0.
3. [done] Add router tests beside `global_filter_runs_first`: a listed host is refused with `blocklisted by` and the list name in the text; an exception is routed; a host blocked by the user's own `block` rule reports the user's rule, not the list; after `Blocklists::update` on the same `Arc`, an existing `Router` refuses a newly listed host without being rebuilt — done when: `cargo test --locked router::` exits 0.
4. [done] Create `tests/blocklists.rs` (behind `#![cfg(feature = "test-support")]`, using `rusty_conduit_engine::test_support` and imitating the setup in `tests/traffic_counters.rs`): through a running engine server, a plain HTTP request and a `CONNECT` to a listed host both get `403`, a SOCKS5 connect by name to a listed host gets reply code `0x02`, and a host that is not listed still works — done when: `cargo test --all-features --locked --test blocklists` exits 0.
5. [done] Fix-up: simplify the recorded type in the observer test, which clippy rejects as `type_complexity` — done when: the three clippy commands in `## Verify` exit 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --no-default-features --locked -- -D warnings
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked
cargo test --no-default-features --locked
cargo test --all-features --locked
git diff --exit-code HEAD -- src/net.rs src/upstream src/http src/socks src/reverse.rs Cargo.toml Cargo.lock
```

## Escalate when
- A request path reaches a dialer without going through `Router::route_with` → stop, set Status: needs-human — reason: name the path.
- `tests/traffic_counters.rs` does not show how to start a server for one of the cases in sub-task 4 → use the nearest example in `tests/error_pages.rs`; if neither fits, stop, set Status: needs-human — reason: the missing case.
- An existing test fails because of the new field → stop, set Status: needs-human — reason: the test and its output.

## Log
- (append-only, one line per event)
- sub-task 1: added BlocklistPolicy, BlockObserver and HostFilter::from_lists_with_blocklists with tests; removed the dead_code allowance
- sub-task 2: added `blocklists` to RoutingInput (default None) and Router; route_with checks it right after the filter; module doc list extended; one routing.rs test
- sub-task 3: added 3 router tests (refusal and exception, the user's rule reported first, live update)
- sub-task 4: added tests/blocklists.rs (plain HTTP, CONNECT, SOCKS5; listed and unlisted hosts)
- verify failed once: clippy `type_complexity` in a test in src/blocklist.rs; added fix-up sub-task 5
- sub-task 5: the test now records each call as one string
- phase verified and closed

## Evidence
- (append-only: command → observed result)
- `cargo test --locked blocklist:: && cargo test --locked filter::` → exit 0, 19 and 9 passed
- `cargo check --all-features --all-targets --locked` → exit 0, no warnings
- `cargo test --locked router::` → exit 0, 44 passed
- `cargo test --all-features --locked --test blocklists` → exit 0, 1 passed
- `## Verify`, first run: the three clippy commands → exit 101, `very complex type used` at src/blocklist.rs:961 (test code); every other command → exit 0
- `## Verify`, second run: all 8 commands → exit 0; unit tests 249 (default), 235 (`--no-default-features`), 293 (`--all-features`) passed, integration tests passed
