#!/usr/bin/env python3
"""Validated release metadata for the hatid image workflows (standard library only).

Run as: python3 -I scripts/release_metadata.py COMMAND [ARGS]

  version                                  print the workspace version from Cargo.toml
  preview-tag VERSION SHA RUN_ID ATTEMPT   print the unique publication tag
  postgres-image                           print the pinned PostgreSQL 17 reference, after checking
                                           that the Compose file and remote-pg-tls.sh agree
  select-digest                            stdin: RepoDigests lines; print the one GHCR digest ref
  verify-labels VERSION REVISION           stdin: `docker image inspect` JSON; check user and labels

Invalid input exits with status 2 and a fixed message. Input values are never echoed, so a bad
value cannot leak into a log.
"""

import json
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO = "ghcr.io/openhatos/hatid"
SOURCE = "https://github.com/OpenHATOS/hatid"
SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
SHA = re.compile(r"[0-9a-f]{40}")
NUMBER = re.compile(r"[0-9]{1,18}")
DIGEST_REF = re.compile(re.escape(REPO) + r"@sha256:[0-9a-f]{64}")
PG_REF = re.compile(r"docker\.io/library/postgres:17@sha256:[0-9a-f]{64}")
DOCKER_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")


def die(message):
    print(f"release_metadata: {message}", file=sys.stderr)
    sys.exit(2)


def workspace_version():
    with (ROOT / "Cargo.toml").open("rb") as handle:
        data = tomllib.load(handle)
    try:
        version = data["workspace"]["package"]["version"]
    except KeyError:
        die("Cargo.toml has no [workspace.package].version")
    if not isinstance(version, str) or not SEMVER.fullmatch(version):
        die("workspace version is not a plain x.y.z number")
    return version


def preview_tag(version, sha, run_id, attempt):
    if not SEMVER.fullmatch(version):
        die("version is not x.y.z")
    if not SHA.fullmatch(sha):
        die("commit is not a full 40-character lowercase SHA")
    if not NUMBER.fullmatch(run_id) or not NUMBER.fullmatch(attempt):
        die("run id or run attempt is not a number")
    tag = f"{version}-preview.{sha}.{run_id}.{attempt}"
    if not DOCKER_TAG.fullmatch(tag):
        die("preview tag is not a valid Docker tag")
    return tag


def postgres_image():
    compose = (ROOT / "deploy/compose/docker-compose.postgres.yml").read_text(encoding="utf-8")
    refs = [ref for ref in re.findall(r"^\s*image:\s*(\S+)\s*$", compose, re.M)
            if ref.startswith("docker.io/library/postgres:")]
    if len(refs) != 1 or not PG_REF.fullmatch(refs[0]):
        die("Compose file does not pin exactly one PostgreSQL 17 image by digest")
    remote = (ROOT / "deploy/compose/smoke/remote-pg-tls.sh").read_text(encoding="utf-8")
    match = re.search(r"^PG_IMAGE='([^']+)'", remote, re.M)
    if not match or match.group(1) != refs[0]:
        die("remote-pg-tls.sh pins a different PostgreSQL image than the Compose file")
    return refs[0]


def select_digest():
    lines = [line.strip() for line in sys.stdin.read().splitlines() if line.strip()]
    if len(lines) != 1 or not DIGEST_REF.fullmatch(lines[0]):
        die("expected exactly one GHCR digest reference")
    return lines[0]


def verify_labels(version, revision):
    if not SEMVER.fullmatch(version) or not SHA.fullmatch(revision):
        die("expected version or revision is malformed")
    try:
        data = json.load(sys.stdin)
    except json.JSONDecodeError:
        die("image inspect output is not JSON")
    if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
        die("image inspect output does not describe one image")
    config = data[0].get("Config") or {}
    labels = config.get("Labels") or {}
    checks = {
        "user": config.get("User") == "65532:65532",
        "title": labels.get("org.opencontainers.image.title") == "hatid",
        "version": labels.get("org.opencontainers.image.version") == version,
        "revision": labels.get("org.opencontainers.image.revision") == revision,
        "source": labels.get("org.opencontainers.image.source") == SOURCE,
    }
    bad = sorted(name for name, ok in checks.items() if not ok)
    if bad:
        die("image user or labels do not match: " + ", ".join(bad))
    return "labels ok"


def main(argv):
    if not argv:
        die("missing command")
    command, args = argv[0], argv[1:]
    if command == "version" and not args:
        out = workspace_version()
    elif command == "preview-tag" and len(args) == 4:
        out = preview_tag(*args)
    elif command == "postgres-image" and not args:
        out = postgres_image()
    elif command == "select-digest" and not args:
        out = select_digest()
    elif command == "verify-labels" and len(args) == 2:
        out = verify_labels(*args)
    else:
        die("unknown command or wrong number of arguments")
    print(out)


if __name__ == "__main__":
    main(sys.argv[1:])
