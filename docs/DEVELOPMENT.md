# Development Guide

Running tests, policy checks, and benchmarks in `rusty-conduit-engine`.

- Back to [README](../README.md) · [Architecture & Modules](ARCHITECTURE.md) · [Divergence Ledger](DIVERGENCE-LEDGER.md)

---

## Verification (CI gates)

Run the full verification suite before any commit or release tag:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo check --no-default-features
cargo test
cargo test --no-default-features
cargo test --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
python3 scripts/check-pure-rust-crypto.py
scripts/check-semver.sh
```

`scripts/check-pure-rust-crypto.py` inspects the Cargo dependency graph and prints `PURE_RUST_CRYPTO_OK` only if neither `openssl-sys` nor `aws-lc-sys` is present.

`scripts/check-semver.sh` fails when the public API breaks code built against the latest release with the same major version. It needs [`cargo-semver-checks`](https://github.com/obi1kenobi/cargo-semver-checks) and the release tags (`git fetch --tags`), and passes when there is no such release yet.

---

## Benchmarks

Two runnable examples measure routing and blocklist performance directly:

```sh
# Times Router::route across 100 / 1000 / 5000 generated rules
cargo run --release --example route_bench

# Measures blocklist table memory footprint and lookup latency
cargo run --release --example blocklist_bench
```

---

## Shared CLI workflows

`.github/workflows/cli-ci.yml` and `.github/workflows/cli-release.yml` are reusable GitHub Actions workflows called by `rusty-conduit`, `rusty-conduit-ssh`, and `rusty-conduit-switch` at a single pinned commit SHA (verified across the family by `rusty-conduit-series/scripts/check-workspace.py`).

---

## Releases & consumer updates

1. Pick the version number from the [Versioning](../README.md#versioning) table, and record every behavior change in [docs/DIVERGENCE-LEDGER.md](DIVERGENCE-LEDGER.md).
2. Bump the version in `Cargo.toml` and create an annotated tag (`git tag -a vX.Y.Z -F notes.md`). Pushing the tag triggers `.github/workflows/release.yml`, which re-verifies the crate and publishes the GitHub Release from the tag message.
3. Update the pinned `tag` in all four consumers (`rusty-conduit`, `rusty-conduit-ssh`, `rusty-conduit-switch`, `rusty-conduit-gui`) together. See [WORKSPACE.md](https://github.com/RustyConduit/rusty-conduit-series/blob/main/docs/WORKSPACE.md) for local `[patch]` testing workflows.
