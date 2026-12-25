# phase-0003 — Shared --block-list flag and list-file loader for the CLIs

- Status: done
- Owner: executor
- Depends on: phase-0002
- Goal: Behind the `cli-support` feature, declare `--block-list` once for the three CLIs and add `BlocklistFiles`, which loads list files into a `Blocklists` and re-reads a file when it changes.
- Done when: every command in `## Verify` exits 0.
- Pattern to follow: src/cli_support/flags.rs (the `--block` argument at the end of `SharedConnectionFlags`) and src/cli_support/preflight.rs:1 (module style)

## Context
The CLIs never download lists: a cron job or a Docker sidecar replaces the files, usually by renaming a new file over the old one, sometimes in a mounted folder. So the loader polls each file's modification time and length instead of using a file watcher; `notify` must not become a dependency.
A list that cannot be read must not stop the proxy: with a sidecar the file may appear a few seconds after startup. The loader reports the problem and that list blocks nothing until the file is readable. When a file that was loaded before becomes unreadable or has no usable entry, its previous entries stay.
`Logger` has no warning level; use `error` for problems and `info` for loads.

Public API, exactly, in the new `src/cli_support/blocklists.rs`:

```rust
/// How often the CLIs look for changed list files.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(60);
/// Larger files are refused.
pub const MAX_FILE_SIZE: u64 = 128 * 1024 * 1024;

pub struct BlocklistFiles { /* private: Arc<Blocklists>, Vec<PathBuf>, Mutex<per-file last seen state> */ }
impl BlocklistFiles {
    /// Read every file. Problems with single files are logged, not returned.
    pub fn load(paths: &[PathBuf], logger: &Logger) -> Result<Arc<Self>, BlocklistError>;
    pub fn lists(&self) -> &Arc<Blocklists>;
    pub fn paths(&self) -> &[PathBuf];
    /// Re-read files whose modification time or length changed, or that appeared. Blocking.
    /// Returns whether any list was replaced.
    pub fn refresh(&self, logger: &Logger) -> bool;
    /// Call `refresh` every `interval` on the blocking pool until every other `Arc` is gone.
    pub fn spawn_refresh(self: &Arc<Self>, interval: Duration, logger: Logger) -> tokio::task::JoinHandle<()>;
}
/// For `validate`: one message per file that is missing, unreadable, too large, or without a usable entry.
pub fn check_files(paths: &[PathBuf]) -> Vec<String>;
```

A list's name is its file name (`multi.txt`); when two paths share a file name, the later ones get ` (2)`, ` (3)` appended. Read bytes and convert with `String::from_utf8_lossy`. All changed files of one `refresh` go into one `Blocklists::update` call. The background task keeps only a `Weak` between ticks.

Log texts: `blocklist multi.txt: 198106 names blocked, 0 lines skipped` (info, after each load); `blocklist multi.txt: cannot read /path/multi.txt: <error>; it blocks nothing until the file can be read` (error, nothing loaded before); `blocklist multi.txt: cannot read /path/multi.txt: <error>; keeping the previous entries` (error, loaded before). Use the same two endings for `has no usable entries` and `is larger than 128 MiB`. Log a problem once per change of the file's state, not on every tick.

Flag, in both `shared_cli_flags!` variants, directly after `--block`, field `pub block_list: Vec<::std::path::PathBuf>`, `value_name = "PATH"`, `value_delimiter = ','`, env suffix `BLOCK_LIST`:
- default help: `Blocklist file: domain list, hosts file, or AdGuard DNS filter; repeatable or comma-separated. Re-read when it changes. Use --allow for exceptions`
- `reverse_proxy = true` help: `Blocklist file for the forward proxy: domain list, hosts file, or AdGuard DNS filter; repeatable or comma-separated. Re-read when it changes. Use --allow for exceptions`

## Scope
- In: `src/cli_support/blocklists.rs` (new), `src/cli_support/mod.rs` (module line and module doc), `src/cli_support/flags.rs`, `tests/cli_flags.rs`
- Out: `src/blocklist.rs`, `src/router/`, `src/routing.rs`, `Cargo.toml`, `Cargo.lock`, `docs/`, every `DOX.md`

## Sub-tasks
1. [done] Add the flag to both macro variants (a new `$block_list_help:literal` parameter of the `@emit` arm, passed like `$block_help`), update the struct's doc comment and the table in the module doc, and add the row after `block` in both tables of `tests/cli_flags.rs` — done when: `cargo test --all-features --locked --test cli_flags` exits 0.
2. [done] Create `src/cli_support/blocklists.rs` with the API and texts from `## Context`, and `pub mod blocklists;` in `src/cli_support/mod.rs` — done when: `cargo check --all-features --all-targets --locked` exits 0.
3. [done] Add unit tests that use a unique folder under `std::env::temp_dir()` and remove it at the end: loads two files; a missing file is reported and loaded by the next `refresh` once it exists; replacing a file by rename with different content is picked up; an unchanged file is not re-read (`refresh` returns `false`); deleting a loaded file keeps its entries and logs once over two `refresh` calls; a file with only comments keeps the previous entries; equal file names in two folders get distinct list names; 33 paths give `TooMany`; `check_files` reports exactly the bad files — done when: `cargo test --all-features --locked cli_support::blocklists` exits 0.
4. [done] Add a tokio test for `spawn_refresh` with a 20 ms interval: a changed file is picked up within 5 s, and after the last `Arc` is dropped the task ends within 5 s — done when: `cargo test --all-features --locked cli_support::blocklists` exits 0 three times in a row.
5. [done] Fix-up: replace `&[path.clone()]` in the tests of src/cli_support/blocklists.rs, which clippy rejects — done when: the clippy commands in `## Verify` exit 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked
cargo test --all-features --locked
git diff --exit-code HEAD -- src/blocklist.rs src/router src/routing.rs Cargo.toml Cargo.lock
```

## Escalate when
- Two writes in one test get the same modification time and length, so a change goes unseen → make the test's contents differ in length; if a real case still needs more than time and length, stop, set Status: needs-human — reason: describe it.
- The API of phase-0001 or phase-0002 does not allow something above → stop, set Status: needs-human — reason: what is missing.

## Log
- (append-only, one line per event)
- sub-task 1: added --block-list to both macro variants, docs, and both test tables; the parse test also covers it
- sub-task 2: added src/cli_support/blocklists.rs; a file that could not be read is retried on every refresh (a permission change alters neither time nor length) but logged once; pipes and devices are refused as "not a regular file"
- sub-task 3: added 9 unit tests (the listed cases, plus a file that becomes readable by a permission change)
- sub-task 4: added the spawn_refresh test
- verify failed once: clippy rejects `&[path.clone()]` in 5 places in the tests; added fix-up sub-task 5
- sub-task 5: the tests use `std::slice::from_ref`
- phase verified and closed

## Evidence
- (append-only: command → observed result)
- `cargo test --all-features --locked --test cli_flags` → exit 0, 4 passed
- `cargo check --all-features --all-targets --locked` → exit 0, no warnings
- `cargo test --all-features --locked cli_support::blocklists` → exit 0, 9 passed
- `cargo test --all-features --locked cli_support::blocklists` three times in a row → exit 0 each, 10 passed
- `## Verify`, first run: `cargo clippy --all-targets --all-features --locked -- -D warnings` → exit 101 (5 × "unnecessary use of `clone` to create a slice", test code only); every other command → exit 0
- `## Verify`, second run: all 6 commands → exit 0; unit tests 249 (default) and 303 (`--all-features`) passed, integration tests passed
- extra: `cargo clippy --all-targets --no-default-features --features cli-support --locked -- -D warnings` → exit 0
