set shell := ["bash", "-euo", "pipefail", "-c"]

# Host port for the throwaway PostgreSQL used by test-pg
pg_port := "55432"

# Format check, clippy with zero warnings, and tests
check:
    cargo fmt --check
    cargo clippy --workspace --all-features --all-targets -- -D warnings
    cargo test --workspace --all-features

# Run tests against a throwaway PostgreSQL 17 container (podman, else docker)
test-pg:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v podman >/dev/null 2>&1; then
        engine=podman
    elif command -v docker >/dev/null 2>&1; then
        engine=docker
    else
        echo "test-pg: needs podman or docker" >&2
        exit 1
    fi
    name=hatid-test-pg
    "$engine" rm -f "$name" >/dev/null 2>&1 || true
    "$engine" run -d --rm --name "$name" -e POSTGRES_PASSWORD=hatid \
        -p "127.0.0.1:{{pg_port}}:5432" postgres:17 >/dev/null
    trap '"$engine" stop "$name" >/dev/null 2>&1 || true' EXIT
    for _ in $(seq 60); do
        "$engine" exec "$name" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1 && break
        sleep 1
    done
    HATID_TEST_POSTGRES_URL="postgres://postgres:hatid@127.0.0.1:{{pg_port}}/postgres" \
        cargo test --workspace --all-features

# Check licenses, advisories, bans and sources against deny.toml
deny:
    cargo deny check
