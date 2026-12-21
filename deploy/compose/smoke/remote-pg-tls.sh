#!/usr/bin/env bash
# Remote PostgreSQL TLS smoke for the hatid release image (issue #20, CP4c).
#
# hatid runs from the image, and PostgreSQL 17 runs in its own container on a private bridge
# network. hatid reaches PostgreSQL by a non-loopback name. The server certificate is signed by a
# local CA for the name postgres-tls. pg_hba accepts TCP only over TLS (`hostssl`) with
# scram-sha-256. The one other rule is `local all all trust`, which covers the image's
# initialisation over the Unix socket inside the disposable container. No socket is shared with
# another container. The container publishes no port. The script checks:
#
#   trusted     verify-full with the trusted CA: hatid starts, is healthy, and /readyz and /jwks
#               answer 200 through a loopback port.
#   wrong CA    the same URL with the CA of another authority: startup fails.
#   wrong host  the same server under a second alias that the certificate does not name: startup
#               fails.
#   plaintext   sslmode=disable: startup is refused before any connection is made. The server also
#               refuses a cleartext connection from the network, so the check is not only in hatid.
#
# Output is limited to fixed stage markers, then one PASS or FAIL line. Container output goes to
# private files. Each file is searched with fixed strings read from a 0600 file, then deleted.
# Nothing from a container, and no password, URL or key, is printed or placed in process arguments.
#
# Ownership: every resource this run creates carries the label hatid.smoke.run=<run id>. Cleanup
# removes a name only when its label matches this run. Preflight also checks that the random names
# are absent. Cleanup runs on failure too, and it checks that every name is gone.
#
# Usage: deploy/compose/smoke/remote-pg-tls.sh [--engine podman|docker]
#   HATID_IMAGE         the hatid image, already present (default localhost/hatid:dev). Not built.
#   HATID_SMOKE_TMPDIR  optional parent for the private temp directory (default TMPDIR or /tmp).
# The PostgreSQL image is pinned below and must already be present. It is not pulled.
set -euo pipefail

PG_IMAGE='docker.io/library/postgres:17@sha256:1b1eb5b6a5814539681da4115da7c68dba070af277f94e0a771b05d3b2ff4b3a'
APP_IMAGE="${HATID_IMAGE:-localhost/hatid:dev}"
ENGINE=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --engine) ENGINE="${2:-}"; shift 2 ;;
        --engine=*) ENGINE="${1#--engine=}"; shift ;;
        *) printf 'usage: remote-pg-tls.sh [--engine podman|docker]\n' >&2; exit 2 ;;
    esac
done

STAGE=precondition
CLEANED=0
T0=$SECONDS
work=""
RUN_ID=""
OWN_CONTAINERS=()
OWN_NETWORKS=()
OWN_VOLUMES=()

# fail CATEGORY: one fixed marker line. The exit then runs the cleanup.
fail() {
    printf 'FAIL stage=%s error=%s\n' "$STAGE" "$1"
    exit 1
}

mark() {
    printf 'ok stage=%s elapsed=%ss\n' "$STAGE" "$((SECONDS - T0))"
}

# owned KIND NAME: exit 0 only when NAME exists and carries this run's label.
owned() {
    local kind=$1 name=$2 got=""
    case "$kind" in
        container) got="$("$ENGINE" container inspect -f '{{index .Config.Labels "hatid.smoke.run"}}' "$name" 2>/dev/null || true)" ;;
        network) got="$("$ENGINE" network inspect -f '{{index .Labels "hatid.smoke.run"}}' "$name" 2>/dev/null || true)" ;;
        volume) got="$("$ENGINE" volume inspect -f '{{index .Labels "hatid.smoke.run"}}' "$name" 2>/dev/null || true)" ;;
    esac
    [ -n "$RUN_ID" ] && [ "$got" = "$RUN_ID" ]
}

# Removes only the names this run owns. Returns 1 if any registered name, or the temp directory,
# is still present.
cleanup_resources() {
    local bad=0 name
    for name in ${OWN_CONTAINERS[@]+"${OWN_CONTAINERS[@]}"}; do
        if owned container "$name"; then
            "$ENGINE" stop -t 10 "$name" >/dev/null 2>&1 || true
            "$ENGINE" rm -f -v "$name" >/dev/null 2>&1 || true
        fi
    done
    for name in ${OWN_VOLUMES[@]+"${OWN_VOLUMES[@]}"}; do
        if owned volume "$name"; then "$ENGINE" volume rm -f "$name" >/dev/null 2>&1 || true; fi
    done
    for name in ${OWN_NETWORKS[@]+"${OWN_NETWORKS[@]}"}; do
        if owned network "$name"; then "$ENGINE" network rm "$name" >/dev/null 2>&1 || true; fi
    done
    for name in ${OWN_CONTAINERS[@]+"${OWN_CONTAINERS[@]}"}; do
        if "$ENGINE" container inspect "$name" >/dev/null 2>&1; then bad=1; fi
    done
    for name in ${OWN_VOLUMES[@]+"${OWN_VOLUMES[@]}"}; do
        if "$ENGINE" volume inspect "$name" >/dev/null 2>&1; then bad=1; fi
    done
    for name in ${OWN_NETWORKS[@]+"${OWN_NETWORKS[@]}"}; do
        if "$ENGINE" network inspect "$name" >/dev/null 2>&1; then bad=1; fi
    done
    if [ -n "$work" ]; then
        rm -rf "$work"
        if [ -e "$work" ]; then bad=1; fi
    fi
    return "$bad"
}

# shellcheck disable=SC2329 # run by the EXIT trap below
on_exit() {
    local rc=$?
    if [ "$CLEANED" -eq 0 ]; then
        CLEANED=1
        if ! cleanup_resources; then
            printf 'FAIL stage=cleanup error=resources-remain\n'
            exit 1
        fi
    fi
    exit "$rc"
}
trap on_exit EXIT

free_port() {
    python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

# http_check URL BODY_TEXT: exit 0 only for HTTP 200 whose body contains BODY_TEXT ("" for none).
# Redirects are not followed, and a proxy from the environment is not used. The body is never
# printed.
http_check() {
    python3 -I -c '
import sys, urllib.request
url, want = sys.argv[1], sys.argv[2]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

ok = False
try:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
    with opener.open(url, timeout=5) as resp:
        body = resp.read(1048576).decode("utf-8", "replace")
        ok = resp.status == 200 and (want == "" or want in body)
except Exception:
    ok = False
sys.exit(0 if ok else 1)
' "$1" "$2" >/dev/null 2>&1
}

running_state() {
    "$ENGINE" inspect -f '{{.State.Running}}' "$1" 2>/dev/null || printf 'unknown'
}

# ---- preconditions -------------------------------------------------------------------------------
STAGE=precondition
if [ -z "$ENGINE" ]; then
    if command -v podman >/dev/null 2>&1; then
        ENGINE=podman
    elif command -v docker >/dev/null 2>&1; then
        ENGINE=docker
    fi
fi
case "$ENGINE" in
    podman|docker) ;;
    *) fail no-engine ;;
esac
command -v "$ENGINE" >/dev/null 2>&1 || fail no-engine
for tool in openssl python3 timeout install; do
    command -v "$tool" >/dev/null 2>&1 || fail missing-tool
done
"$ENGINE" image inspect "$APP_IMAGE" >/dev/null 2>&1 || fail app-image-missing
"$ENGINE" image inspect "$PG_IMAGE" >/dev/null 2>&1 || fail pg-image-missing

RUN_ID="$(openssl rand -hex 4)"
prefix="hatid-rtls-$RUN_ID"
net="$prefix-net"
pgdata="$prefix-pgdata"
appdata="$prefix-data"
pg_name="$prefix-pg"
psql_name="$prefix-psql"
app_ok="$prefix-app"
app_ca="$prefix-app-ca"
app_host="$prefix-app-host"
app_off="$prefix-app-off"

# Random names must not exist. A name that exists is never touched.
for name in "$pg_name" "$psql_name" "$app_ok" "$app_ca" "$app_host" "$app_off"; do
    if "$ENGINE" container inspect "$name" >/dev/null 2>&1; then fail name-in-use; fi
done
if "$ENGINE" network inspect "$net" >/dev/null 2>&1; then fail name-in-use; fi
for name in "$pgdata" "$appdata"; do
    if "$ENGINE" volume inspect "$name" >/dev/null 2>&1; then fail name-in-use; fi
done
LABEL_ARGS=(--label "hatid.smoke=remote-pg-tls" --label "hatid.smoke.run=$RUN_ID")

# ---- temporary files and certificates ------------------------------------------------------------
STAGE=setup
work="$(mktemp -d "${HATID_SMOKE_TMPDIR:-${TMPDIR:-/tmp}}/hatid-rtls.XXXXXXXX")"
chmod 0700 "$work"
mkdir "$work/keys" "$work/db" "$work/ca-trusted" "$work/ca-untrusted"
chmod 0700 "$work/keys" "$work/db"
chmod 0755 "$work/ca-trusted" "$work/ca-untrusted"

# The certificate commands follow scripts/test-pg-tls.sh. The server name is postgres-tls only, so
# the wrong-host alias is refused by name, not by chain.
(
    cd "$work/keys"
    ec=(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes)
    openssl req -x509 "${ec[@]}" -days 2 -keyout ca.key -out ca.pem -subj "/CN=hatid-rtls-ca" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    openssl req -x509 "${ec[@]}" -days 2 -keyout ca2.key -out ca2.pem -subj "/CN=hatid-rtls-untrusted-ca" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    openssl req -new "${ec[@]}" -keyout server.key -out server.csr -subj "/CN=postgres-tls" 2>/dev/null
    printf '%s\n' "subjectAltName=DNS:postgres-tls" "keyUsage=critical,digitalSignature,keyEncipherment" \
        "extendedKeyUsage=serverAuth" >server.ext
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
        -extfile server.ext -out server.crt 2>/dev/null
    chmod 600 ca.key ca2.key server.key
)
install -m 0600 "$work/keys/server.key" "$work/db/server.key"
install -m 0644 "$work/keys/server.crt" "$work/db/server.crt"
install -m 0644 "$work/keys/ca.pem" "$work/ca-trusted/ca.pem"
install -m 0644 "$work/keys/ca2.pem" "$work/ca-untrusted/ca.pem"
rm -rf "$work/keys"

# The password holds characters that need percent-encoding in the URL. It is only written to 0600
# files, and it reaches the helper through its environment, never through an argument.
pw="$(openssl rand -hex 16)@/+%"
enc="$(HATID_RTLS_PW="$pw" python3 -I -c 'import os, urllib.parse; print(urllib.parse.quote(os.environ["HATID_RTLS_PW"], safe=""))')"
app_port="$(free_port)"

(
    umask 077
    printf 'POSTGRES_USER=hatid\nPOSTGRES_DB=hatid\nPOSTGRES_PASSWORD=%s\n' "$pw" >"$work/pg.env"
    printf 'PGPASSWORD=%s\n' "$pw" >"$work/client.env"
    # Fixed strings that must never appear in a container log. Read with grep -F -f.
    printf '%s\n%s\n' "$pw" "$enc" >"$work/secrets.pat"
    printf 'UnknownIssuer\nNotValidForName\nnot valid for name\ninsecure database connection refused\n' \
        >"$work/refusal-markers.pat"
    printf 'UnknownIssuer\n' >"$work/pat-ca.txt"
    printf 'NotValidForName\nnot valid for name\n' >"$work/pat-host.txt"
    printf 'insecure database connection refused\n' >"$work/pat-plain.txt"
    printf 'no encryption\n' >"$work/pat-noenc.txt"
)

# write_app_env FILE HOST SSLMODE: the URL names the CA at the path it is mounted on in the app.
write_app_env() {
    local file=$1 host=$2 mode=$3 url
    url="postgres://hatid:$enc@$host:5432/hatid?sslmode=$mode"
    if [ "$mode" != disable ]; then
        url="$url&sslrootcert=/run/hatid-ca/ca.pem"
    fi
    (
        umask 077
        printf 'HATID_ISSUER=http://localhost:%s\nHATID_LOG_LEVEL=info\nHATID_DATABASE_URL=%s\n' \
            "$app_port" "$url" >"$file"
    )
}
write_app_env "$work/app-ok.env" postgres-tls verify-full
write_app_env "$work/app-host.env" postgres-wrong-host verify-full
write_app_env "$work/app-off.env" postgres-tls disable
mark

# ---- private network, volumes and PostgreSQL -----------------------------------------------------
STAGE=network
OWN_NETWORKS+=("$net")
"$ENGINE" network create "${LABEL_ARGS[@]}" "$net" >/dev/null 2>&1 || fail network-create
OWN_VOLUMES+=("$pgdata" "$appdata")
"$ENGINE" volume create "${LABEL_ARGS[@]}" "$pgdata" >/dev/null 2>&1 || fail volume-create
"$ENGINE" volume create "${LABEL_ARGS[@]}" "$appdata" >/dev/null 2>&1 || fail volume-create
mark

STAGE=postgres-start
# `local` is for the image's initialisation over the Unix socket inside this container only. No
# socket volume is shared with another container. TCP accepts only TLS with scram-sha-256.
tls_start='printf "local all all trust\nhostssl all all all scram-sha-256\n" > /tmp/pg_hba.conf
chown postgres:postgres /tmp/pg_hba.conf
install -o postgres -g postgres -m 600 /certs/server.key /tmp/server.key
install -o postgres -g postgres -m 644 /certs/server.crt /tmp/server.crt
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.crt \
    -c ssl_key_file=/tmp/server.key -c hba_file=/tmp/pg_hba.conf'
OWN_CONTAINERS+=("$pg_name")
# The server has no published port. Two aliases name the same container: postgres-tls is in the
# certificate, and postgres-wrong-host is not.
"$ENGINE" run -d --name "$pg_name" "${LABEL_ARGS[@]}" --pull=never --network "$net" \
    --network-alias postgres-tls --network-alias postgres-wrong-host \
    --env-file "$work/pg.env" -v "$work/db:/certs:ro,Z" -v "$pgdata:/var/lib/postgresql/data" \
    "$PG_IMAGE" sh -c "$tls_start" >/dev/null 2>&1 || fail postgres-start
mark

# probe SSLMODE: one query from a helper container on the same network, over TCP to postgres-tls.
# Its output goes to a private file, and only the exit status is used. Each attempt is bounded by
# connect_timeout and by the outer timeout.
OWN_CONTAINERS+=("$psql_name")
probe() {
    if owned container "$psql_name"; then "$ENGINE" rm -f "$psql_name" >/dev/null 2>&1 || true; fi
    timeout 40 "$ENGINE" run --rm --name "$psql_name" "${LABEL_ARGS[@]}" --pull=never --network "$net" \
        --env-file "$work/client.env" -v "$work/ca-trusted:/run/hatid-ca:ro,Z" \
        --entrypoint psql "$PG_IMAGE" \
        "host=postgres-tls port=5432 user=hatid dbname=hatid sslmode=$1 sslrootcert=/run/hatid-ca/ca.pem connect_timeout=5" \
        -Atc 'select 1' >"$work/probe.log" 2>&1
}

STAGE=postgres-ready
ready=0
for _ in $(seq 120); do
    if [ "$(running_state "$pg_name")" != true ]; then fail postgres-exited; fi
    if probe verify-full; then
        ready=1
        break
    fi
    sleep 1
done
[ "$ready" -eq 1 ] || fail postgres-not-ready
mark

STAGE=postgres-cleartext
if probe disable; then fail cleartext-accepted; fi
if ! grep -q -F -f "$work/pat-noenc.txt" "$work/probe.log"; then fail unexpected-error; fi
rm -f "$work/probe.log"
mark

# ---- hatid with the trusted CA ------------------------------------------------------------------
STAGE=app-start
OWN_CONTAINERS+=("$app_ok")
"$ENGINE" run -d --name "$app_ok" "${LABEL_ARGS[@]}" --pull=never --network "$net" \
    --user 65532:65532 --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777 --cap-drop ALL --security-opt no-new-privileges:true \
    --env-file "$work/app-ok.env" -v "$appdata:/var/lib/hatid" \
    -v "$work/ca-trusted:/run/hatid-ca:ro,Z" -p "127.0.0.1:$app_port:8080" \
    "$APP_IMAGE" >/dev/null 2>&1 || fail app-start
mark

STAGE=app-ready
ready=0
for _ in $(seq 120); do
    if [ "$(running_state "$app_ok")" != true ]; then fail app-exited; fi
    if http_check "http://127.0.0.1:$app_port/readyz" ""; then
        ready=1
        break
    fi
    sleep 1
done
[ "$ready" -eq 1 ] || fail app-not-ready
mark

STAGE=app-health
"$ENGINE" exec "$app_ok" /usr/local/bin/hatid-server healthcheck >/dev/null 2>&1 || fail app-unhealthy
mark

STAGE=app-jwks
http_check "http://127.0.0.1:$app_port/jwks" '"keys"' || fail jwks-mismatch
mark

STAGE=app-stop
"$ENGINE" stop -t 20 "$app_ok" >/dev/null 2>&1 || fail app-stop
# The trusted run's logs are read privately. They must contain no refusal marker and no secret.
# A failed read is a failed run, and an empty file proves nothing: the trusted run prints the setup
# banner and PostgreSQL prints its init output, so both logs must have content.
"$ENGINE" logs "$app_ok" >"$work/app-ok.log" 2>&1 || fail logs-unreadable
"$ENGINE" logs "$pg_name" >"$work/pg.log" 2>&1 || fail logs-unreadable
test -s "$work/app-ok.log" || fail logs-empty
test -s "$work/pg.log" || fail logs-empty
if grep -q -F -f "$work/refusal-markers.pat" "$work/app-ok.log"; then fail unexpected-error; fi
if grep -q -F -f "$work/secrets.pat" "$work/app-ok.log" "$work/pg.log"; then fail secret-in-output; fi
rm -f "$work/app-ok.log" "$work/pg.log"
mark

# expect_refusal STAGE NAME ENVFILE CADIR PATFILE: hatid must exit nonzero within the timeout, and
# its output must contain a line from PATFILE. The output is searched privately and then deleted.
expect_refusal() {
    STAGE=$1
    local name=$2 envf=$3 cadir=$4 patfile=$5 log rc=0
    log="$work/$1.log"
    OWN_CONTAINERS+=("$name")
    timeout 180 "$ENGINE" run --name "$name" "${LABEL_ARGS[@]}" --pull=never --network "$net" \
        --user 65532:65532 --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777 --cap-drop ALL --security-opt no-new-privileges:true \
        --env-file "$envf" -v "$appdata:/var/lib/hatid" -v "$cadir:/run/hatid-ca:ro,Z" \
        "$APP_IMAGE" >"$log" 2>&1 || rc=$?
    if [ "$rc" -eq 124 ]; then fail startup-timeout; fi
    if [ "$rc" -eq 0 ]; then fail started-unexpectedly; fi
    if ! grep -q -F -f "$patfile" "$log"; then fail unexpected-error; fi
    if grep -q -F -f "$work/secrets.pat" "$log"; then fail secret-in-output; fi
    rm -f "$log"
    mark
}

expect_refusal app-wrong-ca "$app_ca" "$work/app-ok.env" "$work/ca-untrusted" "$work/pat-ca.txt"
expect_refusal app-wrong-host "$app_host" "$work/app-host.env" "$work/ca-trusted" "$work/pat-host.txt"
expect_refusal app-plaintext "$app_off" "$work/app-off.env" "$work/ca-trusted" "$work/pat-plain.txt"

# ---- cleanup and result ---------------------------------------------------------------------------
STAGE=cleanup
CLEANED=1
if ! cleanup_resources; then
    printf 'FAIL stage=cleanup error=resources-remain\n'
    exit 1
fi
mark
printf 'PASS remote-pg-tls engine=%s image=%s pg=17 elapsed=%ss\n' "$ENGINE" "$APP_IMAGE" "$((SECONDS - T0))"
exit 0
