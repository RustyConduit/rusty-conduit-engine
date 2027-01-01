# phase-0005 — Harden engine and shared CLI GitHub Actions workflows (F-08)

- Status: done
- Owner: executor
- Depends on: none
- Goal: Eliminate mutable third-party action tags/branches, overly broad token permissions, and release build cache reuse across `.github/workflows/{ci,release,cli-ci,cli-release}.yml`.
- Done when: All four workflow files pin every `uses:` action to a verified 40-char commit SHA (with `# <tag>` comment), `release.yml` scopes `contents: write` to the `release` job only, `ci.yml` declares `permissions: contents: read`, `cli-release.yml` builds release binaries without restoring `Swatinem/rust-cache`, and workflow YAML parses cleanly (plus `actionlint` if Docker is available).
- Pattern to follow: `rusty-conduit-ssh/.github/workflows/release.yml` (full 40-char commit SHA pinning style) and `.github/workflows/cli-release.yml:25-26` (top-level `permissions: contents: read` with job-scoped write permissions).

## Context
- `.github/workflows/release.yml:8-9` sets top-level `permissions: contents: write`, granting write access to the `verify` job; `.github/workflows/ci.yml` omits `permissions:` entirely.
- `.github/workflows/{ci,release,cli-ci,cli-release}.yml` reference third-party actions by mutable tags or branches (`dtolnay/rust-toolchain@stable`, `Swatinem/rust-cache@v2`, `actions/checkout@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `docker/setup-qemu-action@v4`, `docker/setup-buildx-action@v4`, `docker/login-action@v4`, `docker/metadata-action@v6`, `docker/build-push-action@v7`).
- `.github/workflows/cli-release.yml:89-91` restores `Swatinem/rust-cache@v2` inside the release `build` job instead of building release artifacts cleanly from scratch.
- Do NOT break `cli-ci.yml` or `cli-release.yml` `workflow_call` inputs/outputs or the `GLIBC_FLOOR` container build logic.

## Scope
- In: `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/workflows/cli-ci.yml`, `.github/workflows/cli-release.yml`
- Out: `src/`, `tests/`, `Cargo.toml`, `Cargo.lock`, `docs/`, `DOX.md`

## Sub-tasks
1. [done] Resolve the exact current 40-character commit SHA for each referenced GitHub Action tag/branch using `git ls-remote https://github.com/<owner>/<repo>.git` (dereferencing annotated tags `refs/tags/<tag>^{}` when present, falling back to `refs/tags/<tag>` or `refs/heads/<branch>`) and record the exact `repo@sha # ref` mapping in `## Evidence` — done when: every distinct action reference across the four workflow files has a verified 40-hex-char commit SHA.
2. [done] Update `.github/workflows/ci.yml` (add top-level `permissions: contents: read`) and `.github/workflows/release.yml` (change top-level `permissions` to `contents: read` and add job-level `permissions: contents: write` on the `release` job only), pinning every `uses:` to its resolved 40-char SHA with `# <ref>` comment — done when: both files parse cleanly as YAML and contain no unpinned `uses:` references.
3. [done] Update `.github/workflows/cli-ci.yml` and `.github/workflows/cli-release.yml`: pin every `uses:` to its resolved 40-char SHA with `# <ref>` comment, and remove `Swatinem/rust-cache` from `cli-release.yml`'s `build` job so shipped release binaries compile cleanly without restored cache (keep `Swatinem/rust-cache`, SHA-pinned, in `cli-release.yml`'s `verify` job and in `cli-ci.yml`) — done when: both files parse cleanly, contain zero unpinned `uses:` lines, and `cli-release.yml`'s `build` job has no `rust-cache` step.
4. [done] Validate all four workflow YAML files with `ruby -ryaml` (and `actionlint` if Docker is running) and confirm zero unpinned `uses:` references — done when: the `## Verify` command exits 0 and prints `WORKFLOWS_OK`.

## Verify
```sh
ruby -ryaml -e '
Dir.glob(".github/workflows/*.yml").sort.each do |path|
  text = File.read(path)
  YAML.safe_load(text, aliases: true)
  text.each_line.with_index(1) do |line, lineno|
    if (m = line.match(/\buses:\s*([^\s#]+)/))
      ref = m[1]
      abort("unpinned action in #{path}:#{lineno}: #{ref}") unless ref.match?(/@[0-9a-f]{40}\z/)
    end
  end
end
puts "WORKFLOWS_OK"
'
```

## Escalate when
- Network access to `github.com` is blocked so `git ls-remote` cannot resolve action commit SHAs → stop, set Status: needs-human — reason: list the action refs whose SHAs could not be resolved.
- `pyyaml` is not installed in `python3` → verify YAML syntax using an available parser (`ruby -ryaml`, `jq`, or `actionlint`) or escalate if none exist.

## Log
- (append-only, one line per event)
- sub-task 1: resolved all 10 distinct action refs with `git ls-remote` and checked each SHA against GitHub
- sub-tasks 2 and 3: edited the four workflow files in one scripted pass (pins, permissions, `cli-release.yml` `build` cache removal)
- sub-task 4: YAML and pin check passed; `actionlint` skipped because the Docker daemon is not running

## Evidence
- (append-only: command → observed result)
- `git ls-remote https://github.com/<owner>/<repo>.git` for each ref (only `Swatinem/rust-cache@v2` is an annotated tag, dereferenced with `^{}`; `dtolnay/rust-toolchain@stable` is a branch) → mapping:
  - `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7`
  - `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7`
  - `actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8`
  - `docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7`
  - `docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550 # v4`
  - `docker/metadata-action@dc802804100637a589fabce1cb79ff13a1411302 # v6`
  - `docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069 # v4`
  - `docker/setup-qemu-action@99012661954931238ded8c8b007157a8430204e1 # v4`
  - `dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1 # stable`
  - `Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2`
- `https://github.com/<repo>/commit/<sha>.patch` and the raw `action.yml` at each SHA → HTTP 200 and an action file for all 10; `rust-toolchain` at its SHA has `toolchain` default `stable`
- `ruby -ryaml` dump of permissions and cache steps → `ci.yml` top `contents: read`; `release.yml` top `contents: read`, `release` job `contents: write`, `verify` job none; `cli-release.yml` `verify` cache=true, `build` cache=false; `cli-ci.yml` caches kept
- `git diff` → only `uses:` lines, permissions, and the `build` cache step changed; `workflow_call` inputs and `GLIBC_FLOOR` logic untouched
- `## Verify` command → `WORKFLOWS_OK`, exit 0
- `docker run --rm ... rhysd/actionlint:1.7.7` → not run: `Cannot connect to the Docker daemon`
