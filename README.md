# rusty-conduit-engine

**The shared pure-Rust proxy, routing, blocklist, and HTTPS MITM engine powering every RustyConduit tool.**

[![Release](https://img.shields.io/github/v/release/RustyConduit/rusty-conduit-engine)](https://github.com/RustyConduit/rusty-conduit-engine/releases)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/website-rustyconduit.lazyway.io-2563eb)](https://rustyconduit.lazyway.io/)

[Releases](https://github.com/RustyConduit/rusty-conduit-engine/releases) · [Architecture & Modules](docs/ARCHITECTURE.md) · [Development](docs/DEVELOPMENT.md) · [Divergence Ledger](docs/DIVERGENCE-LEDGER.md) · [Website](https://rustyconduit.lazyway.io/)

> [!IMPORTANT]
> **For development, testing, labs, and homelabs.** These tools are well tested and built
> with care, but nothing here is promised to be production-ready, and the proxies have **no
> inbound authentication by default**. Keep them on loopback or a private network you control,
> also with the optional username and password set: clients send those in clear text.

---

<p align="center">
  <img src="https://raw.githubusercontent.com/RustyConduit/rusty-conduit-series/main/site/img/hero.svg" alt="RustyConduit family architecture: clients connect over HTTP, HTTPS, or SOCKS into the shared engine used by rusty-conduit, rusty-conduit-ssh, rusty-conduit-switch, and the desktop app">
</p>

## Highlights

- **One shared engine across the family:** HTTP/1.1 & HTTP/2 forwarding, HTTPS `CONNECT`, SOCKS4/4a/5, and single-port first-byte protocol multiplexing live in one library crate (`rusty_conduit_engine`), so fixes and features land once for every product.
- **Lock-free hot-reload routing & failover:** Compile ordered rules, failover chains, and live per-profile / per-rule traffic counters into immutable `RoutingState` snapshots swapped atomically via `arc-swap`.
- **Fast shared blocklists:** Merge domain lists, hosts files, and AdGuard DNS filters into a single deduplicated table (~2M domains in ~25 MB RAM, ~0.1 µs per lookup) shared across multiple running proxies and reloaded without dropping connections.
- **Opt-in guards for shared listeners:** Require a username and password from HTTP and SOCKS5 clients (`InboundAuth`), and block private networks with one preset (`private_network_rules`). Dials back to the proxy's own listeners are always refused (`SelfLoopGuard`).
- **Extensible for embedders:** Plug in custom upstream transports (such as SSH channels) as API-only `external` dialers, override decisions with `RouteResolver`, and subscribe to structured `AccessRecord` telemetry.
- **Pure-Rust TLS & crypto:** Built strictly on `rustls` + `ring`, `rcgen`, `x509-parser`, and `p12-keystore`. OpenSSL (`openssl-sys`) and `aws-lc-sys` are forbidden and blocked in CI.
- **No CLI bloat by default:** Keeps argument parsing, config files, and file watchers out of the core crate (`cli-support`, `import`, and `test-support` are opt-in features).

## Products built on this engine

| Product | How it uses `rusty-conduit-engine` |
| :--- | :--- |
| [**RustyConduit Desktop App**](https://github.com/RustyConduit/rusty-conduit-gui) | Embeds the engine directly in-process for Proxies, live topology telemetry, shared blocklists, SSH dialers (`external`), and AirSwitch `.bak` import (`import`) |
| [**rusty-conduit**](https://github.com/RustyConduit/rusty-conduit) | Single-binary direct proxy CLI with blocklists, filters, structured logs, and opt-in MITM (`cli-support`) |
| [**rusty-conduit-ssh**](https://github.com/RustyConduit/rusty-conduit-ssh) | Forward proxy over an `external` SSH dialer (built-in `russh`, or OpenSSH's `ssh -D`) plus the engine's `ReverseProxy` for `ssh -R` (`cli-support`) |
| [**rusty-conduit-switch**](https://github.com/RustyConduit/rusty-conduit-switch) | Full Auto Switch router with failover, `SIGHUP` / file-watch hot reload, and AirSwitch import (`cli-support`, `import`) |

## Embed in your Rust project

Pin to a release tag in `Cargo.toml` (all RustyConduit products pin to the same tag):

```toml
[dependencies]
rusty-conduit-engine = { git = "https://github.com/RustyConduit/rusty-conduit-engine", tag = "v1.0.0-rc.1" }
```

Disable regex rule matching if you want a smaller footprint (`exact`, `cidr`, `port`, `weekday`, `time`, and `bypass` rules keep working):

```toml
rusty-conduit-engine = { git = "https://github.com/RustyConduit/rusty-conduit-engine", tag = "v1.0.0-rc.1", default-features = false }
```

## Versioning

From v1.0.0 on, the engine follows [semantic versioning](https://semver.org/): code that builds against one release keeps building against every later release with the same major version. `v1.0.0-rc.1` is a trial of that API.

**Covered:** everything public in the default, `routing`, `cli-support`, and `import` features.

**Not covered:** the `test-support` feature, the exact wording of errors and log messages, and anything marked `#[doc(hidden)]`.

| Change | Release |
| :--- | :--- |
| Add an item, field, or variant | Minor |
| Replace an item with a better one | Minor: the old one keeps working, marked `#[deprecated]` |
| Remove a deprecated item | Major only, collected into one major release |
| Stop insecure behavior, even if it refuses input that worked before | Minor or patch, with a [Divergence Ledger](docs/DIVERGENCE-LEDGER.md) entry |
| An insecure API that cannot be fixed compatibly | Major, released promptly |
| Raise the minimum Rust version (`rust-version` in `Cargo.toml`, now 1.100) | Minor |

Public types are `#[non_exhaustive]`: build them with their constructor or `Default`, and give a `match` on them a catch-all arm. The few exceptions are listed in the [v1.0 API design](docs/V1-API.md).

## Documentation

| Guide | What's inside |
| :--- | :--- |
| **[Architecture & Modules](docs/ARCHITECTURE.md)** | Module layout, Cargo feature flags (`routing`, `cli-support`, `import`, `test-support`), `RouteResolver`, external dialers, blocklist memory model, and pure-Rust crypto policy |
| **[Development Guide](docs/DEVELOPMENT.md)** | CI verification commands, pure-Rust crypto check, routing & blocklist benchmarks, and release tag workflow |
| **[Divergence Ledger](docs/DIVERGENCE-LEDGER.md)** | Every engine behavior change and consumer divergence, with rationale |
| **[Migrating to v1.0](docs/MIGRATING-TO-1.0.md)** | What to change in code written for v0.11.0 |
| **[v1.0 API Design](docs/V1-API.md)** | What changed for v1.0, why, and which public types can never grow |
| **[Host Overrides Proposal](docs/HOST-OVERRIDES.md)** | Design notes for proposed host-override support |
| **[TODO](docs/TODO.md)** | Open items and follow-ups |

## License

BSD-3-Clause — see [LICENSE](LICENSE).
