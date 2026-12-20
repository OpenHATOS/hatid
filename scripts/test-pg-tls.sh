#!/usr/bin/env bash
# Runs the PostgreSQL tests against disposable PostgreSQL 17 containers, covering TLS, a Unix socket
# and a non-loopback address. Usage: scripts/test-pg-tls.sh [cargo test filter]
#
# Two containers are created for this run, each with a unique name and random host ports:
#   tls    accepts TCP only over TLS (pg_hba `hostssl`), so no cleartext reaches it. It answers on
#          127.0.0.1 and on the Unix socket. If this machine has a LAN address, it also answers on
#          that address, so the non-loopback path is tested. Only that one port is published there,
#          and the password is random for this run.
#   plain  has no TLS. It serves the cleartext loopback tests and the no-fallback test.
# Both containers are removed on exit, along with the temporary directory. Nothing else is touched.
#
# Set HATID_TEST_ENGINE (podman or docker) to choose the engine. Set HATID_TEST_NO_LAN=1 to skip
# the LAN address; the remote-address test is then skipped, and it is the only one that needs it.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

engine="${HATID_TEST_ENGINE:-}"
if [ -z "$engine" ]; then
    if command -v podman >/dev/null 2>&1; then
        engine=podman
    elif command -v docker >/dev/null 2>&1; then
        engine=docker
    else
        echo "test-pg-tls: needs podman or docker" >&2
        exit 1
    fi
fi

run_id="$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
# A short path under /tmp keeps the Unix socket path under the 104-byte limit on every platform.
# The directory is mode 0700, so nothing inside it is reachable by other users.
work="$(mktemp -d /tmp/hatid-pg.XXXXXX)"
sock_dir="$work/sock"
created=()

cleanup() {
    for name in ${created[@]+"${created[@]}"}; do
        # Stop first, so the server removes its own lock and socket files. `rm -f` alone sends
        # SIGKILL on Docker, and those files would then stay behind. -v removes this run's
        # anonymous volumes. Only containers named above are touched.
        "$engine" stop -t 30 "$name" >/dev/null 2>&1 || true
        "$engine" rm -f -v "$name" >/dev/null 2>&1 || true
    done
    rm -rf "$work"
}
trap cleanup EXIT

free_port() {
    python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

# The address the kernel picks for an outside route. Nothing is sent.
lan_ip=""
if [ "${HATID_TEST_NO_LAN:-}" != "1" ]; then
    lan_ip="$(ip -4 route get 1.1.1.1 2>/dev/null \
        | awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }' || true)"
    if ! [[ "$lan_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        lan_ip=""
    fi
fi

# Certificates: a trusted CA, an untrusted CA, and a server certificate for localhost, loopback
# and (if any) the LAN address. The keys stay 0600 on the host.
cd "$work"
ec=(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes)
openssl req -x509 "${ec[@]}" -days 2 -keyout ca.key -out ca.pem -subj "/CN=hatid-test-ca" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -x509 "${ec[@]}" -days 2 -keyout ca2.key -out ca2.pem -subj "/CN=hatid-untrusted-ca" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -new "${ec[@]}" -keyout server.key -out server.csr -subj "/CN=localhost" 2>/dev/null
san="DNS:localhost,IP:127.0.0.1"
if [ -n "$lan_ip" ]; then
    san="$san,IP:$lan_ip"
fi
printf '%s\n' "subjectAltName=$san" "keyUsage=critical,digitalSignature,keyEncipherment" \
    "extendedKeyUsage=serverAuth" >server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
    -extfile server.ext -out server.crt 2>/dev/null
chmod 644 server.crt ca.pem ca2.pem
chmod 600 server.key

pw="$(head -c24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c24)"
tls_port="$(free_port)"
plain_port="$(free_port)"
remote_port="$(free_port)"
mkdir "$sock_dir"
# The postgres user inside the container has to write the socket here. The parent is 0700, so
# only this user can reach the directory. The mode is 0777 without the sticky bit, so this user
# can remove files the server creates.
chmod 777 "$sock_dir"

tls_name="hatid-pg-tls-$run_id"
plain_name="hatid-pg-plain-$run_id"

# The container's root copies the key and the certificate to root-owned paths, then starts the
# server as postgres. `hostssl` rules out cleartext over TCP; the socket stays trusted for this user.
# The image's entrypoint chmods and chowns /var/run/postgresql, so the host socket directory is
# mounted at /test-sock instead. It stays host-owned and not sticky, so this user can delete what
# the server writes there. The default socket directory is kept as well.
tls_start='printf "local all all trust\nhostssl all all all scram-sha-256\n" > /tmp/pg_hba.conf
chown postgres:postgres /tmp/pg_hba.conf
install -o postgres -g postgres -m 600 /certs/server.key /tmp/server.key
install -o postgres -g postgres -m 644 /certs/server.crt /tmp/server.crt
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.crt \
    -c ssl_key_file=/tmp/server.key -c hba_file=/tmp/pg_hba.conf \
    -c unix_socket_directories=/var/run/postgresql,/test-sock'

tls_publish=(-p "127.0.0.1:$tls_port:5432")
if [ -n "$lan_ip" ]; then
    tls_publish+=(-p "$lan_ip:$remote_port:5432")
fi
# `:Z` relabels the mounts on SELinux hosts. Other hosts ignore it.
"$engine" run -d --name "$tls_name" -e POSTGRES_PASSWORD="$pw" "${tls_publish[@]}" \
    -v "$work:/certs:ro,Z" -v "$sock_dir:/test-sock:Z" \
    postgres:17 sh -c "$tls_start" >/dev/null
created+=("$tls_name")

"$engine" run -d --name "$plain_name" -e POSTGRES_PASSWORD="$pw" \
    -p "127.0.0.1:$plain_port:5432" postgres:17 >/dev/null
created+=("$plain_name")

# Readiness is checked over TCP. The plain server is ready when pg_isready exits 0. The TLS-only
# server rejects cleartext, so it is ready only when a real SSL session completes: psql with
# sslmode=require runs inside the container, and the password is passed through its environment.
for name in "$tls_name" "$plain_name"; do
    ready=0
    for _ in $(seq 90); do
        if [ "$name" = "$tls_name" ]; then
            "$engine" exec -e PGPASSWORD="$pw" "$name" psql \
                "host=127.0.0.1 user=postgres dbname=postgres sslmode=require" -Atc 'select 1' \
                >/dev/null 2>&1 && ready=1
        else
            "$engine" exec "$name" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1 && ready=1
        fi
        if [ "$ready" -eq 1 ]; then
            break
        fi
        sleep 1
    done
    if [ "$ready" -ne 1 ]; then
        echo "test-pg-tls: a container was not accepting TCP connections after 90s" >&2
        "$engine" logs "$name" 2>&1 | tail -n 20 >&2 || true
        exit 1
    fi
done

export HATID_TEST_POSTGRES_URL="postgres://postgres:$pw@127.0.0.1:$plain_port/postgres"
export HATID_TEST_POSTGRES_PLAIN_URL="$HATID_TEST_POSTGRES_URL"
export HATID_TEST_POSTGRES_TLS_URL="postgres://postgres:$pw@localhost:$tls_port/postgres"
export HATID_TEST_POSTGRES_TLS_CA="$work/ca.pem"
export HATID_TEST_POSTGRES_TLS_WRONG_CA="$work/ca2.pem"
export HATID_TEST_POSTGRES_SOCKET_URL="postgres://postgres:$pw@localhost/postgres?host=$sock_dir"
if [ -n "$lan_ip" ]; then
    export HATID_TEST_POSTGRES_REMOTE_URL="postgres://postgres:$pw@$lan_ip:$remote_port/postgres"
fi
echo "test-pg-tls: engine=$engine tls_port=$tls_port plain_port=$plain_port remote=${lan_ip:+lan}${lan_ip:-none}"

cd "$repo"
cargo test --workspace --all-features --locked "$@"
