# phase-0004 — Benchmark, contract and docs

- Status: done
- Owner: executor
- Depends on: phase-0003
- Goal: Add a blocklist benchmark example, and record the new feature in the DOX contract, the divergence ledger and the README.
- Done when: every command in `## Verify` exits 0.
- Pattern to follow: examples/route_bench.rs:1 (benchmark style) and docs/DIVERGENCE-LEDGER.md (row M-28 for an additive feature)

## Context
The engine's contract says that nothing in the crate loads files or watches them. The planner decided that `cli-support` may now read and poll blocklist files, because the three CLIs would otherwise each carry a copy; default builds still never do. `src/blocklist.rs` itself is part of the default build and does no I/O.
No version bump: the planner does that at release time.

## Scope
- In: `examples/blocklist_bench.rs` (new), `DOX.md` (Project Contract and Feature Map only), `src/router/DOX.md`, `src/lib.rs` (crate doc comment only), `README.md`, `docs/DIVERGENCE-LEDGER.md`
- Out: all other source files, `Cargo.toml`, `Cargo.lock`, the DOX framework text in `DOX.md` above `## Project Contract`

## Sub-tasks
1. [done] Create `examples/blocklist_bench.rs`, run as `cargo run --release --example blocklist_bench --locked -- <file>...`: it reads the files given, one list per file, and prints per file the name and `ListStats`, then the unique names, `table_bytes()` in MB, the time to parse and build, and the mean time of 1,000,000 `BlocklistPolicy::blocked_by` calls over 4 hosts of which at least one is not listed. With no arguments it generates 4 lists of 100,000 names each with an LCG — done when: `cargo run --release --example blocklist_bench --locked` exits 0 and prints those lines.
2. [done] In `DOX.md` Project Contract, change the "No CLI concerns" bullet's list to say no file watching or list-file loading in default builds, and add to the `cli-support` bullet: `load blocklist files and poll them for changes (std only, no \`notify\`)`. Add one contract bullet: `**Blocklists only block.** Lists are untrusted data: the parser takes domain names and nothing else, a list never redirects, never unblocks another list's entry, and never blocks a name without a dot. Names are kept only as hashes.` In the Feature Map add a "Blocklists" entry (Start: `src/blocklist.rs`; Files: `src/router/mod.rs`, `src/cli_support/blocklists.rs`, `tests/blocklists.rs`, `examples/blocklist_bench.rs`) and mention `--block-list` and the loader in the CLI support entry. In `src/router/DOX.md`, add the blocklists step after the global filter in the routing-order bullet and in the "Route decision" entry — done when: `rg -c 'locklist' DOX.md src/router/DOX.md` prints a count for both files.
3. [done] Add `docs/DIVERGENCE-LEDGER.md` row `M-31` (modules `blocklist` (new), `router`, `routing`, `filter`, `cli_support`; consumers all, GUI; decision keep): additive; nothing changes for a consumer that sets no blocklists; names the types, the check order, `from_lists_with_blocklists`, the `--block-list` flag that every CLI using `shared_cli_flags!` gains, and the polling loader; states in one sentence that a CLI which takes this engine version must pass the flag's files to `BlocklistFiles` and `RoutingInput::blocklists`, because an unwired flag is accepted and does nothing; landed: the files and the main test names. Add `blocklist` to the README `## Modules` paragraph with one sentence, and to the module list in the `src/lib.rs` crate doc — done when: `rg -n '^\| M-31 ' docs/DIVERGENCE-LEDGER.md` prints one line.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --all-features --locked -- -D warnings
test -z "$(touch src/lib.rs && cargo doc --no-deps --all-features --locked 2>&1 | grep -iE 'blocklist|error')"
cargo test --all-features --locked
cargo run --release --example blocklist_bench --locked
python3 scripts/check-pure-rust-crypto.py
git diff --exit-code HEAD -- Cargo.toml Cargo.lock
```

## Escalate when
- The `cargo doc` check still prints a line that names a blocklist item after your fix-ups → stop, set Status: needs-human — reason: the messages. (Older warnings about `render_toml` are known and out of scope.)
- The benchmark needs an API that phase-0001 or phase-0002 did not add → stop, set Status: needs-human — reason: what is missing.

## Log
- (append-only, one line per event)
- sub-task 1: added examples/blocklist_bench.rs; also ran it on two small files and on a missing file (exit 1 with a message)
- sub-task 2: updated DOX.md (Project Contract and Feature Map) and src/router/DOX.md
- sub-task 3: added ledger row M-31, the README sentence and the crate doc entry
- phase verified and closed

## Evidence
- (append-only: command → observed result)
- `cargo run --release --example blocklist_bench --locked` → exit 0; 4 lists of 100000 names, 250000 unique, 3.0 MB, parse 40 ms, build 5 ms, 109 ns per lookup
- `rg -c 'locklist' DOX.md src/router/DOX.md` → 4 and 3
- `rg -n '^\| M-31 ' docs/DIVERGENCE-LEDGER.md` → one line (108)
- `## Verify`: all 7 commands → exit 0; 303 unit tests with `--all-features` and all integration tests passed; `PURE_RUST_CRYPTO_OK`; benchmark 118 ns per lookup
