# v1.0.0 API cleanup (design)

Status: **implemented in `v1.0.0-rc.1`** (approved 2027-01-02). `v1.0.0` follows once the apps have
run on it for a while. Ledger entries: M-53 to M-56 in `DIVERGENCE-LEDGER.md`.

Version 1.0 promises that code built against the engine keeps compiling until v2.0. Today the
public API cannot keep that promise: almost any addition breaks it. v0.11.0 was a breaking
release because of one new error variant and one flag that gained a value.

This cleanup changes types and visibility only. Proxy behavior, CLI flags, config files, and log
formats stay the same, so the apps need only a minor or patch release. The one exception is the new `WARN` log level (see Decisions).

## Where the API stands at v0.11.0

Counted by script, so treat the numbers as close, not exact:

| | Total | Ready for 1.0 | Needs work |
| :--- | :--- | :--- | :--- |
| Public enums | 43 | 4 `#[non_exhaustive]` | 39 |
| Public structs with public fields | 54 | 12 `#[non_exhaustive]` | 42 |
| Public module-level items | 331 | 214 named by at least one app | 117 named by none |

## Changes

### 1. Hide internals

Make the items that no app names `pub(crate)`, unless one is part of a public signature or is a
deliberate extension point. The largest groups:

- `router::condition` and `router::validate`: matchers, parsers, and the checks behind
  `Router` compilation.
- `socks::v4`, `socks::v5`, `socks::web_guard`: protocol constants, parsers, `TlsHello`.
- `http::forward` and `http::mitm_tunnel`: header helpers and tunnel internals.
- `mitm::cache` and `mitm::signer`: reaping intervals, `normalize_host`.
- `mux`: protocol sniffing.

Keep the extension points public even though no app names them: `RelayGuard` with
`GuardVerdict`, and `BlockObserver`.

The engine's own integration tests in `tests/` can see only the public API. Tests that use a
hidden item move into the crate as unit tests.

This comes first, because a hidden type needs none of the changes below.

### 2. Make additions non-breaking

- **Error enums** (`CaError`, `RoutingError`, `ServerError`, `MitmError`, `ImportError`,
  `DialError`, and the rest): add `#[non_exhaustive]`.
- **Structs the engine returns** (`HttpAccessRecord`, `SocksLogRecord`, `RouteDecision`,
  `ShutdownReport`, `ListStats`, `Imported*`): add `#[non_exhaustive]`.
- **Structs the apps build with a literal** need a constructor or `Default` first, because
  `#[non_exhaustive]` forbids literals outside the crate: `RoutingState`, `RoutingConfig`,
  `RuleConfig`, `SocksLogRecord`, `KeepaliveSettings`, `RouteRequest`, and `ReverseForward`.
  The GUI's `RoutingState { router, ..saved }` becomes `with_router`. Porting the apps showed
  that `PassphraseError`, `RouteBlocked`, `AccessDenied`, and `HostLevels` need one as well.

Clippy's `exhaustive_enums` and `exhaustive_structs` enforce this rule in CI: a public type is
marked, or it allows the lint and says why. Closed on purpose:

| Type | Why it cannot grow |
| :--- | :--- |
| `OneOrMany` | One or many leaves no third case |
| `UpstreamTlsVerification` | All, some, or none. Apps report it to the user, and a catch-all arm could hide an unsafe mode |
| `SystemClock`, `SystemResolver`, `WebGuard` | Nothing to configure |
| `FixedClock` | A fixed clock is one instant |
| `Shared*` flag structs | `shared_cli_flags!` creates them inside the app, where the attribute has no effect. Apps fill them through clap or `Default`, never with a literal |
| `test_support` types | Not covered by the promise (see section 5) |

The attribute does not cover everything, so these rules do:

- The fields of an existing enum variant never change; new information gets a new variant.
- A public trait gains only methods that have a default body.
- A public list constant is a slice, not an array, whose length is part of its type
  (`LogLevel::ALL`, `Inbound::ALL`).

### 3. Secrets wipe themselves

These public fields are plain `String`s, so copies stay in memory after use (the limit recorded
in M-42 and M-50):

- `MitmOptions::passphrase`
- `ProfileConfig::password`
- `FileMitmConfig`, `MitmCliValues`, and `MitmSettings`: `ca_passphrase`
- `FileAuthConfig` and `AuthCliValues`: `password`

Replace them with one engine type, `Secret`: wiped on drop, redacted in `Debug`, compared in
constant time, and read and written by serde as a plain string, so config files do not change.
The hand-written `Debug` impls that exist only to hide these fields can then go.

### 4. Third-party types

A public signature that names a pre-1.0 crate's type ties the engine's major version to that
crate. Found so far:

| Type | Where | Proposal |
| :--- | :--- | :--- |
| `rustls::ClientConfig` (0.23) | `upstream::http::client_config`, MITM client configs | Hide where no app needs it, accept it elsewhere |
| `rcgen::KeyPair` (0.14) | `CaMaterial::key_pair` | Hide. The GUI calls it only to store an uploaded CA, so give it `key_pkcs8_der()`, which returns bytes that wipe themselves |
| `time::OffsetDateTime` (0.3) | `CaMaterial` validity, `format_timestamp` | Accept |
| `CertificateDer` (`rustls-pki-types` 1.x) | `CaMaterial::chain`, `cert` | Accept; already 1.x |

Accepting a type means that a breaking upgrade of its crate needs an engine major version.

### 5. Write the promise down

Add a "Versioning" section to the README:

- Semver covers the default, `routing`, `cli-support`, and `import` features.
- It does not cover `test-support`, exact error and log wording, or anything `#[doc(hidden)]`.
- Every security fix that refuses input accepted before gets a divergence-ledger entry.

What each kind of change needs:

| Change | Release |
| :--- | :--- |
| Add an item, field, or variant | Minor |
| Replace an item with a better one | Minor: the old one keeps working, marked `#[deprecated]` |
| Remove a deprecated item | Major only; collect removals for one major release |
| Stop insecure behavior, even if it refuses input that worked before | Minor or patch |
| An insecure API that cannot be fixed compatibly | Major, released promptly |
| Raise the minimum Rust version | Minor |

`scripts/check-semver.sh` runs `cargo semver-checks` in CI against the latest release with the same
major version, so that an accidental break fails the pull request.

## Decisions

1. **Config enums are `#[non_exhaustive]`** (`ProfileType`, `Inbound`, `PortSpec`, and
   `Condition` if it stays public), so a new profile or rule type is a minor release. The two
   places in the apps that match on them today already have a catch-all arm. When a type is
   added, search the apps for where it needs support; the compiler does not point there.
2. **Add a `WARN` log level** between `ERROR` and `INFO`, before 1.0 and as a separate change.
   Warnings about unverified TLS are logged as `ERROR   WARN: …` in the v0.11.0 apps, because
   no level fits. `--log-level` then also accepts `WARN`.
3. **Declare a minimum Rust version** (`rust-version`): the stable version current at the
   release. A minor release may raise it.

## Not in v1.0.0

- Host overrides (`HOST-OVERRIDES.md`): new API, no breaking change, so it can follow in 1.x.
- Publishing to crates.io: decide after 1.0.
- Renaming the `blocked_web_in_mitm` log status: it breaks log parsers, so it stays paired with
  the CLIs' v3.0.0 (`TODO.md`).

## Order of work

1. Hide internals, and move the affected tests.
2. Add `Secret`.
3. Add constructors, then `#[non_exhaustive]`.
4. Add the `WARN` level.
5. Port all four apps against the local engine and run their full test suites.
6. Add the README section, `rust-version`, and `cargo semver-checks`.
7. Release `v1.0.0-rc.1`, and use the apps on it for a while.
8. Release `v1.0.0`, then the apps.
