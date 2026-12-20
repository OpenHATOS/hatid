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
    # Start a new container and keep its ID. A port conflict fails here, and
    # existing containers are never removed.
    cid=$("$engine" run -d --rm -e POSTGRES_PASSWORD=hatid \
        -p "127.0.0.1:{{pg_port}}:5432" postgres:17)
    trap '"$engine" stop "$cid" >/dev/null 2>&1 || true' EXIT
    ready=0
    for _ in $(seq 60); do
        if "$engine" exec "$cid" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 1
    done
    if [ "$ready" -ne 1 ]; then
        echo "test-pg: PostgreSQL in container $cid was not accepting connections after 60s (port {{pg_port}})" >&2
        "$engine" logs "$cid" 2>&1 | tail -n 20 >&2 || true
        exit 1
    fi
    HATID_TEST_POSTGRES_URL="postgres://postgres:hatid@127.0.0.1:{{pg_port}}/postgres" \
        cargo test --workspace --all-features

# Run PostgreSQL tests on disposable TLS, socket and LAN containers (scripts/test-pg-tls.sh)
test-pg-tls *filter:
    bash scripts/test-pg-tls.sh {{filter}}

# Check licenses, advisories, bans and sources against deny.toml
deny:
    cargo deny check
