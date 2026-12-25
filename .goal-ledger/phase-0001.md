# phase-0001 — Blocklist parser and shared table

- Status: done
- Owner: executor
- Depends on: none
- Goal: Add `src/blocklist.rs` with the list parser and `Blocklists`, a compact table of hashed names that can be replaced while proxies use it.
- Done when: every command in `## Verify` exits 0.
- Pattern to follow: src/filter.rs:345 (`DomainIndex`: module style, doc comments, suffix walk) and src/filter.rs:510 (`compiled_filter_agrees_with_check_host`: randomized comparison test with a small LCG, no new dependency)

## Context
Lists hold about 2 million names, so names are never kept: each is stored as a 64-bit hash plus marks saying which lists contain it. Up to 32 lists share one table, one bit per list; several proxies read the same table and each looks only at its own lists.
A list is untrusted data. The parser takes domain names from it and nothing else: it can never redirect, never block an IP address, and never block a whole top-level domain (a name without a dot).
This phase adds the module and its unit tests only. Nothing uses it yet, so mark items that would warn as unused only if clippy really complains; public items do not.

Public API, exactly these names and signatures:

```rust
/// Most lists one [`Blocklists`] can hold (one bit each).
pub const MAX_LISTS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BlocklistError {
    #[error("{0} blocklists are configured; the most is {MAX_LISTS}")]
    TooMany(usize),
    #[error("blocklist name {0:?} is empty or used twice")]
    BadName(String),
    #[error("unknown blocklist {0:?}")]
    UnknownList(String),
}

/// What one list held, counted after removing duplicates within the list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ListStats {
    pub blocked: usize,     // distinct names it blocks
    pub exceptions: usize,  // distinct names its own `@@` lines except
    pub skipped: usize,     // non-comment lines (or hosts-file names) that were not usable
}

pub struct ParsedList { /* private */ }
impl ParsedList { pub fn stats(&self) -> ListStats; }

pub struct Blocklists { /* private */ }
impl Blocklists {
    pub fn new(names: Vec<String>) -> Result<Self, BlocklistError>;
    pub fn names(&self) -> &[String];
    /// Parse one list's text. CPU-bound: call it off the async runtime.
    pub fn parse(&self, text: &str) -> ParsedList;
    /// Replace (`Some`) or empty (`None`) the given lists, by index into `names`; every other
    /// list keeps its entries. Lookups see the old table until the new one is ready.
    pub fn update(&self, changes: Vec<(usize, Option<ParsedList>)>);
    pub fn stats(&self, list: usize) -> ListStats;
    /// Unique names in the table.
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    /// Bytes held by the table.
    pub fn table_bytes(&self) -> usize;
    /// Bit mask of the lists in `mask` that block `host`.
    pub(crate) fn lookup(&self, host: &str, mask: u32) -> u32;
}
```

Table layout (private): `keys: Vec<u64>` sorted and unique, `marks: Vec<u32>` (same length, an index into `mark_sets`), `mark_sets: Vec<Marks>` with `Marks { subdomains: u32, exact: u32, except: u32 }`, and `stats: Vec<ListStats>`. `Blocklists` holds `names`, one `std::collections::hash_map::RandomState` created in `new` and used for every hash (so old and new entries stay comparable), `table: arc_swap::ArcSwap<Table>`, and a `std::sync::Mutex<()>` that serializes `update`. `update` clears the changed lists' bits from the old entries, merges in the new ones, drops entries whose three masks are all 0, calls `shrink_to_fit` on the vectors, and stores the new table. An index `>= names.len()` in `update` is ignored.

Parser rules, line by line, after removing a leading `\u{feff}` from the text, trimming whitespace, and lowercasing:
1. Empty lines and lines starting with `#`, `!`, or `[` are comments (not counted).
2. Lines starting with `||` or `@@||`: the name is everything up to the first `^`. What follows the `^` must be exactly empty, `|`, `$important`, or `|$important`; otherwise the line is skipped. `||` marks the name and its subdomains as blocked (`subdomains`); `@@||` marks it and its subdomains as an exception of this list (`except`).
3. Otherwise split at whitespace, and stop at the first word starting with `#`. If the first word parses as an IP address, it is a hosts-file line: the address must be unspecified or loopback (else the line is skipped), and each further word is a name blocked exactly (`exact`), without its subdomains.
4. Otherwise a line with exactly one word is a name blocked with its subdomains (`subdomains`); a leading `*.` is removed first. A line with more words is skipped.
5. A name is usable only if `filter::validate_domain` accepts it, it contains a dot, and it does not parse as an IP address; remove one trailing dot first. An unusable name counts as 1 in `skipped`.
A `#` inside a word is not a comment: `example.com##.ad` is one unusable word, never `example.com`.

Lookup: strip `[ ]`, return 0 for an IP address or an empty table; normalize with `filter::normalize_domain`; for the host and each parent that contains a dot, find the hash by binary search; collect `subdomains` of every level, `exact` of the host itself only, and `except` of every level; return `(subdomains | exact) & !except & mask`.

## Scope
- In: `src/blocklist.rs` (new), `src/lib.rs` (the `pub mod blocklist;` line only), `src/filter.rs` (only to make `validate_domain` and `strip_brackets` `pub(crate)`)
- Out: every other file; `Cargo.toml` and `Cargo.lock` (no new dependency)

## Sub-tasks
1. [done] Create `src/blocklist.rs` with the API, table and parser from `## Context`, a module doc comment that states the three accepted formats and that a list can only block, and add `pub mod blocklist;` to `src/lib.rs` before `pub mod filter;` — done when: `cargo check --locked` exits 0.
2. [done] Add parser unit tests in the same file covering, each as its own assertion: `ads.example.com` and `*.ads.example.com` (blocks the name and `x.ads.example.com`); `0.0.0.0 t.example.com` and `127.0.0.1 a.example.com b.example.com # note` (exact only, `x.t.example.com` is not blocked); `::1 c.example.com`; `10.0.0.1 evil.example.com` (skipped); `0.0.0.0 0.0.0.0`, `127.0.0.1 localhost`, `com`, `*.com`, `192.0.2.1` (all skipped); `||ad.example.com^`, `||ad.example.com^|`, `||ad.example.com^$important` (blocked with subdomains); `||ad.example.com^$third-party`, `||ad*.example.com^`, `||ad.example.com/path^`, `|https://x.example.com^`, `example.com##.ad`, `example.com/ads`, `two words` (all skipped); `@@||ok.example.com^` together with `||example.com^` (blocks `example.com` and `a.example.com`, not `ok.example.com` nor `x.ok.example.com`); comments `# x`, `! x`, `[Adblock Plus]`; `\u{feff}` before the first line; CRLF line ends; upper case; one trailing dot; and that a duplicate line counts once in `stats` — done when: `cargo test --locked blocklist::` exits 0.
3. [done] Add table tests: an exception in list A does not unblock the same name blocked by list B; `lookup` honours `mask`; `update` with `Some` for one list and `None` for another leaves a third list unchanged; `stats`, `len`, and `is_empty` follow updates; `new` rejects 33 names, an empty name, and a repeated name; an IP host and `[::1]` never match; `Example.COM.` matches `example.com` — done when: `cargo test --locked blocklist::` exits 0.
4. [done] Add `lookup_agrees_with_a_plain_model`: with an LCG as in the pattern test, build 4 lists of 200 random entries from a few labels, each entry one of the three kinds, and compare `lookup` for 20,000 random hosts with a plain scan written in the test over the unhashed entries — done when: `cargo test --locked blocklist::` exits 0.
5. [done] Add `update_while_reading`: one thread runs `update` 50 times, alternating a list between two texts that both contain `always.example.com`, while another thread looks that name up in a loop and never sees it missing — done when: `cargo test --locked blocklist::` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --no-default-features --locked -- -D warnings
cargo test --locked blocklist::
cargo test --locked
cargo test --no-default-features --locked blocklist::
git diff --exit-code HEAD -- Cargo.toml Cargo.lock
```

## Escalate when
- A rule in `## Context` contradicts a test case in the sub-tasks → stop, set Status: needs-human — reason: quote both.
- The work seems to need a new dependency or a change outside `## Scope` → stop, set Status: needs-human — reason: what and why.

## Log
- (append-only, one line per event)
- sub-task 1: added src/blocklist.rs (API, table, parser), `pub mod blocklist;`, and pub(crate) on validate_domain and strip_brackets
- sub-task 2: added 8 parser tests, one assertion per listed case
- sub-task 3: added 5 table tests
- sub-task 4: added lookup_agrees_with_a_plain_model; first run failed only on an extra coverage assertion of mine (expected all 16 list combinations, the random data gives 15), relaxed to "each list blocks some hosts and not others"
- sub-task 5: added update_while_reading
- note for the planner: an adblock rule without `^` (`||ad.example.com`) is counted as skipped, read from rule 2's "what follows the `^`"; `lookup` carries `#[allow(dead_code)]` until phase-0002 uses it
- phase verified and closed

## Evidence
- (append-only: command → observed result)
- `cargo check --locked` → Finished, no warnings
- `cargo test --locked blocklist::` → exit 0, 8 passed
- `cargo test --locked blocklist::` → exit 0, 13 passed
- `cargo test --locked blocklist::` → first run 13 passed, 1 failed (`seen.len()` 15, expected 16; the model comparison itself agreed); after the fix exit 0, 14 passed
- `cargo test --locked blocklist::` → exit 0, 15 passed
- `## Verify`: `cargo fmt --check` → exit 0; `cargo clippy --all-targets --locked -- -D warnings` → exit 0; the same with `--no-default-features` → exit 0; `cargo test --locked blocklist::` → exit 0, 15 passed; `cargo test --locked` → exit 0, 240 unit tests and all integration tests passed; `cargo test --no-default-features --locked blocklist::` → exit 0, 15 passed; `git diff --exit-code HEAD -- Cargo.toml Cargo.lock` → exit 0
- extra: `cargo clippy --all-targets --all-features --locked -- -D warnings` → exit 0
