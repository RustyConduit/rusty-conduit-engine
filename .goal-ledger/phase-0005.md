# phase-0005 — Harden engine and shared CLI GitHub Actions workflows (F-08)

- Status: todo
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
1. [todo] Resolve the exact current 40-character commit SHA for each referenced GitHub Action tag/branch using `git ls-remote https://github.com/<owner>/<repo>.git` (dereferencing annotated tags `refs/tags/<tag>^{}` when present, falling back to `refs/tags/<tag>` or `refs/heads/<branch>`) and record the exact `repo@sha # ref` mapping in `## Evidence` — done when: every distinct action reference across the four workflow files has a verified 40-hex-char commit SHA.
2. [todo] Update `.github/workflows/ci.yml` (add top-level `permissions: contents: read`) and `.github/workflows/release.yml` (change top-level `permissions` to `contents: read` and add job-level `permissions: contents: write` on the `release` job only), pinning every `uses:` to its resolved 40-char SHA with `# <ref>` comment — done when: both files parse cleanly as YAML and contain no unpinned `uses:` references.
3. [todo] Update `.github/workflows/cli-ci.yml` and `.github/workflows/cli-release.yml`: pin every `uses:` to its resolved 40-char SHA with `# <ref>` comment, and remove `Swatinem/rust-cache` from `cli-release.yml`'s `build` job (keep it in `verify` / `cli-ci.yml` if desired, or remove from release `verify` too — remove from `cli-release.yml` `build` at minimum so shipped binaries compile cleanly without restored cache) — done when: both files parse cleanly, contain zero unpinned `uses:` lines, and `cli-release.yml`'s `build` job has no `rust-cache` step.
4. [todo] Validate all four workflow YAML files with Python (`yaml.safe_load`) and, if Docker is running, `actionlint` per `DOX.md` — done when: YAML parsing and unpinned-`uses:` grep check pass cleanly.

## Verify
```sh
python3 -c '
import glob, re, sys, yaml
for path in sorted(glob.glob(".github/workflows/*.yml")):
    with open(path) as f:
        text = f.read()
    yaml.safe_load(text)
    for lineno, line in enumerate(text.splitlines(), 1):
        m = re.search(r"\buses:\s*([^\s#]+)", line)
        if m:
            ref = m.group(1)
            if not re.search(r"@[0-9a-f]{40}$", ref):
                sys.exit(f"unpinned action in {path}:{lineno}: {ref}")
print("WORKFLOWS_OK")
'
```

## Escalate when
- Network access to `github.com` is blocked so `git ls-remote` cannot resolve action commit SHAs → stop, set Status: needs-human — reason: list the action refs whose SHAs could not be resolved.
- `pyyaml` is not installed in `python3` → verify YAML syntax using an available parser (`ruby -ryaml`, `jq`, or `actionlint`) or escalate if none exist.

## Log
- (append-only, one line per event)

## Evidence
- (append-only: command → observed result)
