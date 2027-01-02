#!/usr/bin/env bash
# Fails when the public API breaks code built against the latest release with the same major
# version. Passes when there is no such release yet. Needs cargo-semver-checks and the tags.
#
# Usage: scripts/check-semver.sh [BASELINE_TAG]
set -euo pipefail
cd "$(dirname "$0")/.."

major=$(sed -n 's/^version = "\([0-9]*\)\..*/\1/p' Cargo.toml | sed -n 1p)
# `versionsort.suffix=-` orders v1.0.0-rc.1 before v1.0.0.
baseline=${1:-$(git -c versionsort.suffix=- tag --list "v${major}.*" --sort=-v:refname | sed -n 1p)}
if [ -z "$baseline" ]; then
  echo "No v${major}.* release to compare with yet."
  exit 0
fi

# `test-support` is left out: semver does not cover it.
echo "Comparing with ${baseline}"
cargo semver-checks --baseline-rev "$baseline" --release-type minor \
  --only-explicit-features --features default,cli-support,import
