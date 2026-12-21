#!/usr/bin/env bash
# Checks that a built hatid image carries the repository's license texts, byte for byte, and that it
# still runs as the nonroot user. The image is never started: a container is created, the license
# directory is copied out, and the container is removed.
#
# Usage: scripts/check-image-licenses.sh <image> [engine]
#   image   the local image reference to check, for example hatid:ci
#   engine  docker or podman (default: docker)
#
# Exit status: 0 when every check passes, 1 when a check fails, 2 for a usage or setup error.
set -euo pipefail

image="${1:-}"
engine="${2:-docker}"
if [[ -z "$image" ]]; then
    echo "usage: scripts/check-image-licenses.sh <image> [docker|podman]" >&2
    exit 2
fi
if ! command -v "$engine" >/dev/null 2>&1; then
    echo "check-image-licenses: $engine was not found" >&2
    exit 2
fi

repo="$(cd "$(dirname "$0")/.." && pwd)"
license_dir=/usr/share/licenses/hatid
expected=(LICENSE LICENSE-MIT LICENSE-APACHE)

# Exit 2 is a setup failure: the scratch directory, the container or its inspection could not be
# made, and no engine output is shown (it can carry the image's details). Exit 1 is a check failure.
setup_failure() {
    echo "check-image-licenses: $*" >&2
    exit 2
}
check_failure() {
    echo "check-image-licenses: $*" >&2
    exit 1
}

work=""
cid=""
# Removes only what this run made: its container, and its scratch directory when one was made.
cleanup() {
    if [[ -n "$cid" ]]; then
        "$engine" rm -f "$cid" >/dev/null 2>&1 || true
    fi
    if [[ -n "$work" ]]; then
        rm -rf -- "$work"
    fi
}
trap cleanup EXIT

work="$(mktemp -d 2>/dev/null)" || setup_failure "cannot create a scratch directory (check TMPDIR)"

if ! cid="$("$engine" create "$image" 2>/dev/null)" || [[ -z "$cid" ]]; then
    cid=""
    setup_failure "$engine could not create a container from $image"
fi

if ! user="$("$engine" inspect --format '{{.Config.User}}' "$cid" 2>/dev/null)"; then
    setup_failure "$engine could not inspect the container"
fi
if [[ "$user" != "65532:65532" ]]; then
    check_failure "the image user is '$user', expected 65532:65532"
fi

if ! "$engine" cp "$cid:$license_dir/." "$work/" >/dev/null 2>&1; then
    check_failure "$license_dir could not be copied out of the image"
fi

# Exactly the expected files, and nothing else, in the license directory.
found="$(cd "$work" && find . -mindepth 1 -maxdepth 1 | sed 's#^\./##' | LC_ALL=C sort | tr '\n' ' ')"
want="$(printf '%s\n' "${expected[@]}" | LC_ALL=C sort | tr '\n' ' ')"
if [[ "$found" != "$want" ]]; then
    echo "check-image-licenses: $license_dir holds '$found', expected '$want'" >&2
    exit 1
fi

for name in "${expected[@]}"; do
    if ! cmp -s "$repo/$name" "$work/$name"; then
        echo "check-image-licenses: $name in the image differs from the repository" >&2
        exit 1
    fi
done

echo "check-image-licenses: $license_dir matches the repository (${expected[*]}); user $user"
