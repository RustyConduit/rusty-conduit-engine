# Architecture & Modules

How `rusty-conduit-engine` (`rusty_conduit_engine`) is structured, what each Cargo feature enables, and how embedders extend it.

- Back to [README](../README.md) · [Development Guide](DEVELOPMENT.md) · [Divergence Ledger](DIVERGENCE-LEDGER.md)

---

## Crate design goals

- **One behavior across every tool:** All four products (`rusty-conduit-gui`, `rusty-conduit`, `rusty-conduit-ssh`, `rusty-conduit-switch`) run the exact same HTTP/SOCKS listeners, blocklist table, routing engine, failover dialer, and MITM stack.
- **No CLI opinions in the core:** Argument parsing (`clap`), TOML file parsing (`toml`), and filesystem watching (`notify`) stay in consumers. Shared CLI helpers are gated behind opt-in Cargo features.
- **Zero response/DNS caching:** Streams bodies without full buffering. Only dynamically signed MITM leaf certificates are cached in memory, bounded by both TTL and an entry cap.

---

## Module map

| Module | Responsibility |
| :--- | :--- |
| `server` | Separate or single-port TCP listeners (`TCP_NODELAY`, 4096 listen backlog), connection limits, and graceful drain-on-shutdown (`Server`, `EngineHandlers`, `ShutdownReport`) |
| `mux` | First-byte protocol sniffing to multiplex HTTP, SOCKS4/4a, and SOCKS5 on one port |
| `http` | HTTP/1.1 & HTTP/2 forward proxy, opaque `CONNECT` tunnels, MITM interception path, and customizable HTML error pages (`ErrorPageTemplate`) |
| `auth` | Optional inbound username and password (`InboundAuth`), checked by `http` (`407`, Basic) and `socks` (RFC 1929); SOCKS4/4a is refused when it is set |
| `socks` | SOCKS4, SOCKS4a, and SOCKS5 `CONNECT` server with relay-guard hooks and optional web-traffic blocking |
| `mitm` | User-supplied PEM or PKCS#12 CA loading, per-host leaf signing (`rcgen`), bounded leaf cache, upstream TLS verification modes (`bypass_hosts`, `insecure_hosts`) |
| `routing` | Serde profile/rule model, `RoutingInput` compilation, immutable `RoutingState`, lock-free `SharedRouting` (`arc-swap`), `RouteResolver`, and live per-profile / per-rule traffic counters |
| `router` | Table-wide first-match rule index (host keys, wildcards, regexes, CIDRs, ports, host levels, weekday/time, URL rules) and config validation |
| `upstream` | Dialers for `direct`, `block`, `http`, `https`, `socks5`, `socks4a`, API-only `external` dialers, `FailoverDialer`, and `ProfileRegistry` |
| `reverse` | Ephemeral loopback server (`ReverseProxy`) published over a remote forward (such as `ssh -R`) that egresses strictly through `direct` with its own filter |
| `filter` | Destination allow/block rules (IP, CIDR, FQDN, `*.domain`) enforced on hostnames and resolved IPs (`CompiledFilter`), and the private-network preset (`private_network_rules`) |
| `blocklist` | Shared deduplicated domain table (`Blocklists`) parsing domain lists, hosts files, and AdGuard DNS filters, plus per-proxy selections, exceptions, and observers (`BlocklistPolicy`) |
| `net` | OS-resolver dialing with RFC 8305 Happy Eyeballs, TCP keepalive tuning, refusal of dials to the proxy's own listeners (`SelfLoopGuard`), `PrefixedStream`, and 32 KiB bidirectional relay |
| `logging` | 7-level diagnostic logger, buffered `text` (logfmt) / `json` (NDJSON) access log writers, and the structured `AccessRecord` embedder sink |
| `cli_support` *(feature)* | `RLIMIT_NOFILE` raising (`fdlimit`), startup preflight checks, shutdown signals, `app_version!`, shared `[auth]`/`[mitm]`/`[logging]` merge, `shared_cli_flags!`, and `--block-list` file watcher |
| `import` *(feature)* | AirSwitch / ZeroOmega / SwitchyOmega `.bak` converter and commented TOML renderer |
| `test_support` *(feature)* | Hermetic test CA (`TestCa`), echo/HTTP/TLS test origins, TLS client, and log capture fixtures for consumer test suites |

---

## Cargo features

| Feature | Default | Purpose |
| :--- | :---: | :--- |
| `routing` | Yes | Enables regex-based rule matching (`regex`): `host_wildcard`, `host_regex`, `url_wildcard`, `url_regex`, and wildcard `bypass` hosts. Without it, exact-host, CIDR/IP, port, host-level, weekday, time, keyword, inbound, and `<local>`/IP/CIDR bypass rules still work; regex rules return a clear compile error naming the feature. |
| `cli-support` | No | Opt-in helpers shared by the three CLI binaries (`rlimit`, `libc`, `tokio/signal`). |
| `import` | No | Enables `.bak` import (`import::airswitch`); implies `routing`. Used by `rusty-conduit-switch` and `rusty-conduit-gui`. |
| `test-support` | No | Exposes reusable test fixtures (`TestCa`, mock origins, log capture) with zero extra dependencies. |

---

## Extending the engine

- **External dialers (`upstream`):** Embedders can register a custom `UpstreamDialer` under an API-only `external` profile (never accepted in config files). `rusty-conduit-ssh` and `rusty-conduit-gui` use it to dial directly into pure-Rust `russh` channels, or through the `ssh -D` port of an OpenSSH process.
- **Custom route resolution (`RouteResolver`):** Implement `RouteResolver` to override or inspect routing decisions dynamically without mutating rules. `resolve_route_async` handles optional DNS resolution (`resolve_dns`) off the hot path.
- **Live counters & hot reload:** Calling `RoutingState::with_counters_from` during a reload preserves `hits`, `active`, `bytes_in`, and `bytes_out` for profiles and rules that survive into the new config while dropping stale ones.
- **Shared blocklists:** Multiple proxies can hold references to one `Blocklists` instance (~2M deduplicated domains in ~25 MB RAM, ~0.1 µs lookup) and hot-swap updated lists while connections remain open.

---

## Pure-Rust crypto policy

All TLS and X.509 operations use `rustls` (with the `ring` crypto provider), `tokio-rustls`, `rustls-platform-verifier`, `rcgen`, `x509-parser`, and `p12-keystore`. C-based TLS/crypto crates (`openssl-sys`, `aws-lc-sys`) must never enter the dependency graph on any target platform. CI enforces this via `scripts/check-pure-rust-crypto.py`.
