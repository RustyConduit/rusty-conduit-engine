# Migrating to v1.0

What to change in code that uses `rusty-conduit-engine` v0.11.0. Proxy behavior, config files, and
log formats stay the same; the compiler points at every spot except the last row. Background:
[v1.0 API design](V1-API.md) and ledger entries M-53 to M-56 in the
[Divergence Ledger](DIVERGENCE-LEDGER.md).

- Back to [README](../README.md) · [Divergence Ledger](DIVERGENCE-LEDGER.md)

## Moved or replaced (M-53)

| v0.11.0 | v1.0 |
| :--- | :--- |
| `http::mitm_tunnel::client_config_with_roots` | `http::client_config_with_roots` |
| `http::mitm_tunnel::MitmInterceptor` | `http::MitmInterceptor` |
| `socks::web_guard::WebGuard` | `socks::WebGuard` |
| `import::airswitch::{convert, parse_options, …}` | `import::{convert, parse_options, …}` |
| `router::condition::{Clock, FixedClock, LocalTime, Resolver, SystemClock, SystemResolver}` | the same names in `router` |
| `router::validate::RouterError` | `router::RouterError` |
| `CaMaterial::key_pair()?.serialize_der()` | `CaMaterial::key_pkcs8_der()`, which cannot fail |

Everything else in `mux`, `router::{condition, validate}`, `http::{error_page, forward, mitm_tunnel,
tunnel}`, `socks::{v4, v5, web_guard}`, and `upstream::{block, direct, socks4a}` was internal and is
now private. If you need one of those items, open an issue: making it public again is a minor release.

## Passwords and passphrases are `Secret` (M-54)

Applies to `MitmOptions::passphrase`, `ProfileConfig::password`, the `cli_support` passphrase and
password fields, `InboundAuth::new`, and `with_credentials` on the HTTP and SOCKS5 dialers.

| v0.11.0 | v1.0 |
| :--- | :--- |
| `options.passphrase = Some(text)` | `options.passphrase = Some(text.into())` |
| `profile.password.as_deref()` | `profile.password.as_ref().map(Secret::expose)` |
| `with_credentials(Some((user, password)))` | `with_credentials(Some((user, password.into())))` |

`Secret` hides itself in `Debug`, so a hand-written `Debug` that existed only for that can be derived.
Check first that it hides nothing else.

## Public types are `#[non_exhaustive]` (M-55)

A `match` on an engine enum needs a catch-all arm. A struct literal needs a constructor:

| v0.11.0 | v1.0 |
| :--- | :--- |
| `KeepaliveSettings { idle, interval, retries }` | `KeepaliveSettings::new(idle, interval, retries)` |
| `ReverseForward { remote, local }` | `ReverseForward::new(remote, local)` |
| `RouteRequest { inbound, host, port, scheme, url }` | `RouteRequest::new(inbound, host, port).with_scheme(scheme).with_url(url)` |
| `RoutingConfig { default: OneOrMany::One(name), ..Default::default() }` | `RoutingConfig::all_to(name)` |
| `RoutingState { router, ..saved }` | `saved.with_router(router)` |
| `RuleConfig { target, name: None, … }` | `RuleConfig::new(target)`, then set fields |
| `HostLevels { min, max }` | `HostLevels::new(min, max)` |
| `SocksLogRecord { … }` | `SocksLogRecord::new(ts, client, proto, cmd, target)`, then set fields |
| `PassphraseError { path, source }` | `PassphraseError::new(path, source)` |
| `RouteBlocked { profile }` | `RouteBlocked::new(profile)` |
| `AccessDenied(message)` | `AccessDenied::new(message)` |
| other structs with `Default` | `let mut x = T::default();`, then set fields |

`LogLevel::ALL` and `Inbound::ALL` are slices, so iterate with `for &level in LogLevel::ALL`.

## New log level `WARN` (M-56)

`--log-level` accepts `WARN`, between `ERROR` and `INFO`. The compiler does not point at places that
list the levels, such as a settings page or a help text: add it there. Log warnings with
`Logger::warn`.
