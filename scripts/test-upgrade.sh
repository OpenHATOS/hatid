#!/usr/bin/env bash
# Upgrade and rollback proof: the pinned prior release against this tree, on SQLite and PostgreSQL.
#
# The script is the only runner that builds the prior release. It builds it from the pinned commit,
# offline and locked, in a target directory of its own, and it refuses a preset
# HATID_UPGRADE_PRIOR_BIN, so no other binary can stand in for the prior release.
#
# Needs HATID_TEST_POSTGRES_URL, a loopback PostgreSQL 17 server whose role may create databases.
# The URL is never printed. Output is limited to fixed diagnostics, the result line, the evidence
# lines and the names and outcomes of tests. The raw log is private and is removed on exit.
set -euo pipefail
umask 077

readonly PRIOR_SHA=ffe29ce554a4936a7c83522f0c0a8bb10048c2d4
# One line per scenario and backend. The test binary prints each line when its scenario passes.
readonly EXPECTED_EVIDENCE=(
    "UPGRADE-EVIDENCE postgres prior-0012"
    "UPGRADE-EVIDENCE sqlite prior-0012"
)

fail() {
    echo "$1" >&2
    exit 1
}

[[ -z ${HATID_UPGRADE_PRIOR_BIN:-} ]] || fail "HATID_UPGRADE_PRIOR_BIN must not be set: this script builds the prior release itself"
[[ -n ${HATID_TEST_POSTGRES_URL:-} ]] || fail "HATID_TEST_POSTGRES_URL is not set"
command -v realpath >/dev/null || fail "realpath is required"

root=$(realpath -e "$(git rev-parse --show-toplevel)")
candidate_target=$(realpath -m "${CARGO_TARGET_DIR:-$root/target}")
candidate_sha=$(git -C "$root" rev-parse HEAD)

tmp_base=$(realpath -e "${TMPDIR:-/tmp}")
tmp=$(mktemp -d "$tmp_base/upgrade.XXXXXXXX")
tmp=$(realpath -e "$tmp")
cleanup() {
    rm -rf -- "$tmp"
}
trap cleanup EXIT

if [[ -n ${HATID_UPGRADE_PRIOR_SRC:-} ]]; then
    src=$(realpath -e "$HATID_UPGRADE_PRIOR_SRC")
    [[ $src != "$root" ]] || fail "the prior source must not be the candidate tree"
    [[ $(git -C "$src" rev-parse HEAD) == "$PRIOR_SHA" ]] || fail "the prior source is not at the pinned commit"
    [[ -z $(git -C "$src" status --porcelain) ]] || fail "the prior source has local changes"
    prior_target=$src/target
else
    git -C "$root" cat-file -e "$PRIOR_SHA^{commit}" 2>/dev/null || fail "the pinned prior commit is not in this repository"
    src=$tmp/prior
    mkdir "$src"
    git -C "$root" archive "$PRIOR_SHA" | tar -x -C "$src"
    prior_target=$tmp/prior-target
fi
prior_target=$(realpath -m "$prior_target")
[[ $prior_target != "$candidate_target" ]] || fail "the prior build must not share the candidate target directory"

# The prior build gets none of the candidate's build settings, and it runs offline from its lock.
(
    cd "$src"
    env -u RUSTC_WRAPPER -u CARGO_BUILD_RUSTC_WRAPPER CARGO_TARGET_DIR="$prior_target" \
        cargo build --locked --offline -p hatid-server
) >"$tmp/build.log" 2>&1 || fail "the prior release did not build"
prior_bin=$prior_target/debug/hatid-server
[[ -x $prior_bin ]] || fail "the prior binary is missing"

status=0
(
    cd "$root"
    HATID_UPGRADE_PRIOR_BIN=$prior_bin cargo test --locked -p hatid-server --all-features --test upgrade -- --test-threads=1 --nocapture
) >"$tmp/test.log" 2>&1 || status=$?

if [[ $status -ne 0 ]]; then
    # Only test names and their outcomes are shown. Panic text and other output stay private.
    grep -oE '^test [a-z0-9_]+ \.\.\. (ok|FAILED|ignored)' "$tmp/test.log" || true
    fail "the upgrade tests failed"
fi

result=$(grep -E '^test result: ' "$tmp/test.log" | tail -n 1 || true)
[[ $result == *"; 0 failed; 0 ignored; "* ]] || fail "the result line reports failures or ignored tests"
[[ $result == *"; 0 filtered out"* ]] || fail "the result line reports filtered tests"

evidence=$(grep -oE 'UPGRADE-EVIDENCE [a-z]+ [a-z0-9-]+' "$tmp/test.log" | LC_ALL=C sort || true)
expected=$(printf '%s\n' "${EXPECTED_EVIDENCE[@]}" | LC_ALL=C sort)
[[ $evidence == "$expected" ]] || fail "the evidence lines differ from the expected set"

if [[ -z $(git -C "$root" status --porcelain) ]]; then tree=clean; else tree=dirty; fi
echo "prior commit: $PRIOR_SHA"
echo "candidate commit: $candidate_sha ($tree)"
echo "$evidence"
echo "$result"
