# phase-0002 — Move GitHub Actions to current majors

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: No workflow uses an action major that targets Node.js 20.
- Done when: the Verify block exits 0
- Pattern to follow: .github/workflows/ci.yml:18 (major-version tag, no SHA pin)

## Context
GitHub warns on every run that these actions target Node.js 20 and are forced onto Node.js 24.
The versions below were looked up on 2026-12-24. Keep the repo's style of pinning a major tag.
`dtolnay/rust-toolchain@stable` and `Swatinem/rust-cache@v2` are current and stay as they are.
The runner labels are phase-0003's job.

## Scope
- In: .github/workflows/ci.yml, .github/workflows/cli-ci.yml, .github/workflows/cli-release.yml, .github/workflows/release.yml
- Out: every other file; `runs-on` and `os:` values; `run:` scripts

## Sub-tasks
1. [done] In the four workflows replace: actions/checkout@v4 to @v7, actions/upload-artifact@v4 to @v7, actions/download-artifact@v4 to @v8, docker/setup-qemu-action@v3 to @v4, docker/setup-buildx-action@v3 to @v4, docker/login-action@v3 to @v4, docker/metadata-action@v5 to @v6, docker/build-push-action@v6 to @v7 — done when: `git diff --stat` lists only these four files and every changed line is a `uses:` line
2. [done] For each of the eight actions, read the release notes of every major between old and new (`gh api repos/OWNER/REPO/releases`) and record in `## Evidence` any breaking change that affects an input or behaviour these workflows use — done when: Evidence has one line per action

## Verify
```sh
! grep -nE 'actions/(checkout|upload-artifact|download-artifact)@v[1-6]([^0-9]|$)|docker/(setup-qemu|setup-buildx|login)-action@v[1-3]([^0-9]|$)|docker/metadata-action@v[1-5]([^0-9]|$)|docker/build-push-action@v[1-6]([^0-9]|$)' .github/workflows/*.yml && docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:latest -ignore 'label "[a-z0-9.-]+" is unknown' .github/workflows/ci.yml .github/workflows/cli-ci.yml .github/workflows/cli-release.yml .github/workflows/release.yml
```

## Escalate when
- a release note says an input used here was removed or changed its default in a way that alters a published artifact, image tag, or archive name → stop, set Status: needs-human — reason: the action, the input, and the note
- actionlint reports an error that already exists on the baseline commit → stop, set Status: needs-human — reason: the exact message

## Log
- (append-only, one line per event)
- sub-task 1: moved the eight actions to the listed majors in the four workflows
- sub-task 2: read the release notes of every major between old and new, plus the later minors the tags resolve to

## Evidence
- (append-only: command → observed result)
- `git diff --stat -- .github` → 4 files, 22 insertions, 22 deletions; changed lines without `uses:` → 0
- all eight new major tags exist, and each action.yml at that tag says `using: node24` (`gh api`); Swatinem/rust-cache@v2 is node24 and dtolnay/rust-toolchain@stable is composite
- actions/checkout v5 to v7: no input used here changed. v6 keeps the token in a separate file, not in .git/config (`git fetch origin` in release.yml relies on it through git config; not run here). v6.0.2 preserves tag annotations, so the comment above that fetch in release.yml is outdated but the fetch is harmless. v7 blocks fork checkouts on pull_request_target and workflow_run, which no workflow here or in the CLIs uses
- actions/upload-artifact v5 to v7: no breaking change here. v7 adds `archive`, and its default still zips, so names and content are unchanged
- actions/download-artifact v5 to v8: v5 changes the path for single downloads by ID only; these workflows download by name or pattern. v8 fails on a digest mismatch instead of warning, and unzips only zipped artifacts, which these are
- docker/setup-qemu-action v4: Node 24 and ESM only; used without inputs
- docker/setup-buildx-action v4: removes deprecated inputs and outputs; used without inputs
- docker/login-action v4: Node 24 and ESM only; registry, username and password unchanged
- docker/metadata-action v6: list inputs now keep `#` inside values; no value here contains `#`, so image tags are unchanged
- docker/build-push-action v7: removes the DOCKER_BUILD_NO_SUMMARY and DOCKER_BUILD_EXPORT_RETENTION_DAYS envs; neither is used here
- the Verify block → exit 0; no old major left, actionlint prints nothing
