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

work="$(mktemp -d)"
cid=""
cleanup() {
    if [[ -n "$cid" ]]; then
        "$engine" rm -f "$cid" >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

cid="$("$engine" create "$image")"

user="$("$engine" inspect --format '{{.Config.User}}' "$cid")"
if [[ "$user" != "65532:65532" ]]; then
    echo "check-image-licenses: the image user is '$user', expected 65532:65532" >&2
    exit 1
fi

"$engine" cp "$cid:$license_dir/." "$work/"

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
