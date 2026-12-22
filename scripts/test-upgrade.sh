#!/usr/bin/env bash
# Build schema 0012 from tracked files alone, then exercise both databases with the candidate.
# Use a disposable loopback PostgreSQL 17 server whose role has CREATEDB. The URL, child
# output and raw cargo diagnostics must stay private, even on failure.
set -euo pipefail
umask 077

readonly PRIOR_SHA=ffe29ce554a4936a7c83522f0c0a8bb10048c2d4

fail() {
    echo "$1" >&2
    exit 1
}

[[ -z ${HATID_UPGRADE_PRIOR_BIN:-} && -z ${HATID_UPGRADE_PRIOR_SRC:-} ]] ||
    fail "Unset prior release overrides. This script builds the pinned commit."
[[ -n ${HATID_TEST_POSTGRES_URL:-} ]] || fail "HATID_TEST_POSTGRES_URL is not set"
root=$(git rev-parse --show-toplevel)
cd "$root"
candidate_sha=$(git rev-parse HEAD)
git cat-file -e "$PRIOR_SHA^{commit}" 2>/dev/null || fail "Fetch the pinned prior commit before running the upgrade checks."
if [[ -z $(git status --porcelain) ]]; then tree=clean; else tree=dirty; fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/upgrade.XXXXXXXX")
tmp=$(realpath "$tmp")
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/prior"
git --no-replace-objects archive "$PRIOR_SHA" | tar -x -C "$tmp/prior"
(
    cd "$tmp/prior" || exit 1
    unset HATID_TEST_POSTGRES_URL RUSTC_WRAPPER CARGO_BUILD_RUSTC_WRAPPER
    CARGO_TARGET_DIR="$tmp/prior-target" cargo build --locked --offline -p hatid-server --bin hatid-server
) >"$tmp/build.log" 2>&1 || fail "The prior server failed to build. Fetch locked dependencies first."
prior_bin=$tmp/prior-target/debug/hatid-server
[[ -x $prior_bin ]] || fail "The prior binary is missing."

if ! HATID_UPGRADE_PRIOR_BIN="$prior_bin" cargo test --locked -p hatid-server --all-features \
    --test upgrade -- --test-threads=1 --nocapture >"$tmp/test.log" 2>&1
then
    grep -oE '^test [a-z0-9_]+ \.\.\. (ok|FAILED|ignored)' "$tmp/test.log" || true
    fail "The upgrade tests failed."
fi

# Match the entire set, including multiplicity. Never echo an unvalidated line from the log.
for backend in postgres sqlite; do
    for scenario in boundary interruption prior-0012 rollback upgrade; do
        echo "UPGRADE-EVIDENCE $backend $scenario"
    done
done >"$tmp/expected"
grep '^UPGRADE-EVIDENCE' "$tmp/test.log" | LC_ALL=C sort >"$tmp/actual" || fail "No upgrade evidence."
cmp -s "$tmp/expected" "$tmp/actual" || fail "Unexpected or missing upgrade evidence."
result=$(grep -Ex 'test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored; [0-9]+ measured; 0 filtered out; finished in [0-9.]+s' "$tmp/test.log") ||
    fail "The upgrade run was incomplete."
[[ $(git rev-parse HEAD) == "$candidate_sha" ]] || fail "The candidate changed during the run."
if [[ -n $(git status --porcelain) ]]; then tree=dirty; fi
echo "prior commit: $PRIOR_SHA"
echo "candidate commit: $candidate_sha ($tree)"
cat "$tmp/actual"
echo "$result"
