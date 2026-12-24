# phase-0004 — Bump the crate to 0.8.1 and bring the docs in step

- Status: todo
- Owner: planner
- Depends on: phase-0003
- Goal: The tree is ready to be tagged v0.8.1.
- Done when: the Verify block exits 0
- Pattern to follow: none

## Context
Consumers pin the engine by tag, so they need a release to pick up the new dependency majors.
No public API or behaviour changes are intended, so this is a patch release. The tag is pushed only after the merge.

## Scope
- In: Cargo.toml, Cargo.lock, README.md, docs/, DOX.md
- Out: src/, tests/, .github/

## Sub-tasks
1. [todo] Set `version = "0.8.1"` in Cargo.toml and refresh the crate's own entry in Cargo.lock — done when: `cargo metadata --locked` reports 0.8.1
2. [todo] Update the docs that name the current engine version as the one to depend on — done when: no install instruction names v0.8.0

## Verify
```sh
cargo metadata --locked --no-deps --format-version 1 | grep -q '"version":"0.8.1"' && cargo test --locked
```

## Escalate when
- the diff since v0.8.0 contains a public API change → stop, set Status: needs-human — reason: the changed item

## Log
- (append-only, one line per event)

## Evidence
- (append-only: command → observed result)
