//! `rusty-conduit-engine`: the shared proxy and routing engine behind the
//! rusty-conduit CLI family (`rusty-conduit`, `rusty-conduit-ssh`,
//! `rusty-conduit-switch`).
//!
//! The crate uses a pure-Rust TLS/crypto stack (`rustls` with the `ring`
//! provider); OpenSSL and `aws-lc` are never linked.
//!
//! Modules: the routing/profile model and compiled snapshots ([`routing`]), rule matching
//! ([`router`]), upstream dialers ([`upstream`]), the HTTP/HTTPS ([`http`]) and
//! SOCKS4/4a/5 ([`socks`]) protocol engines, HTTPS MITM ([`mitm`]), listeners and
//! protocol multiplexing ([`server`]), optional inbound authentication ([`auth`]), destination
//! filtering ([`filter`]), subscribed blocklists ([`blocklist`]), socket helpers ([`net`]), and
//! logging ([`logging`]).
//! Configuration-file loading stays in the CLIs.
//!
//! The default-on `routing` cargo feature provides regex-based rule matching. Without it, every
//! module still builds, and rules that use regex-based conditions fail to compile with an error
//! that names the feature.

// A type that a public item exposes must have a public path.
#![warn(unnameable_types)]
// Adding a field or variant must not break a caller: mark a public type `#[non_exhaustive]`, or
// allow the lint on it with the reason it can never grow.
#![warn(clippy::exhaustive_enums, clippy::exhaustive_structs)]

pub mod auth;
pub mod blocklist;
pub mod filter;
pub mod http;
pub mod logging;
pub mod mitm;
pub(crate) mod mux;
pub mod net;
pub mod reverse;
pub mod router;
pub mod routing;
pub mod secret;
pub mod server;
pub mod socks;
pub mod upstream;

/// Support shared by the rusty-conduit CLIs (feature `cli-support`, off by default).
#[cfg(feature = "cli-support")]
pub mod cli_support;
/// `.bak` importer for AirSwitch / ZeroOmega / SwitchyOmega backups (feature `import`).
#[cfg(feature = "import")]
pub mod import;
/// Fixtures for consumers' tests (feature `test-support`, off by default).
#[cfg(feature = "test-support")]
#[allow(clippy::exhaustive_structs, reason = "not covered by semver")]
pub mod test_support;

#[cfg(test)]
mod tests {
    #[test]
    fn crate_builds() {
        assert_eq!(env!("CARGO_PKG_NAME"), "rusty-conduit-engine");
    }
}
