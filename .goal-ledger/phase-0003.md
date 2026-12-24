# phase-0003 — Build Linux release binaries in an Ubuntu 22.04 container

- Status: done
- Owner: planner
- Depends on: phase-0002
- Goal: Keep the glibc 2.35 floor without the retiring ubuntu-22.04 runners, and prove it in the CLIs' normal CI.
- Done when: the Verify block exits 0
- Pattern to follow: .github/workflows/cli-release.yml:110 (the existing floor check)

## Context
GitHub stops supporting Ubuntu 22.04 runners on 2027-04-17. The user wants the floor kept (Ubuntu 22.04, Debian 12).
The build jobs move to ubuntu-26.04 runners with `container: ubuntu:22.04`, which has the same glibc.
cli-release.yml only runs on a tag, so cli-ci.yml gets the same build and floor check on both architectures.

## Scope
- In: .github/workflows/cli-release.yml, .github/workflows/cli-ci.yml, DOX.md
- Out: src/, tests/, Cargo.toml, .github/workflows/ci.yml, .github/workflows/release.yml

## Sub-tasks
1. [done] Run the two Linux build entries of cli-release.yml in an ubuntu:22.04 container on ubuntu-26.04 and ubuntu-26.04-arm, installing the build tools the container lacks — done when: actionlint passes and no `os:` value names ubuntu-22.04
2. [done] Add a job to cli-ci.yml that builds the caller's release binary the same way on both architectures and applies the same floor check — done when: actionlint passes
3. [done] Reproduce the container build locally for rusty-conduit and check the binary's newest GLIBC symbol version — done when: it is 2.35 or older and the binary prints its version in debian:12
4. [done] Update the DOX.md lines that describe the runners — done when: `grep -n 'ubuntu-22.04 runner' DOX.md` finds nothing

## Verify
```sh
! grep -nE 'os: ubuntu-22\.04' .github/workflows/*.yml && ! grep -n 'ubuntu-22.04 runner' DOX.md && docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:latest -ignore 'label "[a-z0-9.-]+" is unknown' .github/workflows/ci.yml .github/workflows/cli-ci.yml .github/workflows/cli-release.yml .github/workflows/release.yml
```

## Escalate when
- a binary built in the container needs glibc newer than 2.35 → stop, set Status: needs-human — reason: the symbol and the crate that needs it

## Log
- (append-only, one line per event)
- planner: moved the two Linux release entries into ubuntu:22.04 containers on ubuntu-26.04 runners and added the linux-release job to cli-ci.yml

## Evidence
- (append-only: command → observed result)
- `docker run rhysd/actionlint` on the four workflows → exit 0, no output
- arm64 container build of rusty-conduit main with the workflow's package list → success; newest symbol GLIBC_2.34 (floor 2.35)
- that binary with `--version` in debian:12, debian:13, and ubuntu:22.04 → `rusty-conduit 2.5.2-dev` in each
- not run here: the amd64 container build and the release workflow itself; each CLI's pull request runs the new job on both architectures
