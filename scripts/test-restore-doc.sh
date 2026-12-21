#!/usr/bin/env bash
# Runs the naming, restore and backup command blocks from deploy/compose/README.md with a mock
# `docker` on PATH, so their failure paths are tested without a container engine. The blocks are
# extracted from the README itself, so the documented text is what is tested. Failure messages
# name the check only; mock output is never printed.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
readme="$repo/deploy/compose/README.md"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

blocks="$work/blocks"
mock="$work/bin"
backup="$work/backup"
log="$work/mock.log"
state="$work/created-volumes"
mkdir "$blocks" "$mock" "$backup"
: > "$log"
printf 'pgdata' > "$backup/pgdata.tar"
printf 'data' > "$backup/hatid-data.tar"

# Every fenced sh block with an explicit `|| exit 1` guard.
awk -v dir="$blocks" '
  /^```sh$/ { inblock = 1; buf = ""; has = 0; next }
  /^```$/ && inblock {
    inblock = 0
    if (has) { n++; f = dir "/block-" n ".sh"; printf "%s", buf > f; close(f) }
    next
  }
  inblock { buf = buf $0 "\n"; if ($0 ~ /\|\| exit 1/) has = 1 }
' "$readme"

# Classify by content. Each kind must appear exactly once.
naming=""; pg_restore=""; sqlite_restore=""; pg_backup=""; sqlite_backup=""
kinds_ok=1
for f in "$blocks"/block-*.sh; do
  # The patterns below are literal shell text from the README.
  # shellcheck disable=SC2016
  if grep -q 'project $NEW is unused' "$f"; then
    naming=$f
  elif grep -q -- '-xpf -' "$f" && grep -q 'pgdata.tar' "$f"; then
    pg_restore=$f
  elif grep -q -- '-xpf -' "$f" && grep -q 'hatid-data.tar' "$f"; then
    sqlite_restore=$f
  elif grep -q -- '-cpf -' "$f" && grep -q 'hatid-postgres_pgdata' "$f"; then
    pg_backup=$f
  elif grep -q -- '-cpf -' "$f" && grep -q 'hatid_hatid-data' "$f"; then
    sqlite_backup=$f
  else
    kinds_ok=0
  fi
done
if [ "$kinds_ok" -ne 1 ] || [ "$(find "$blocks" -type f | wc -l)" -ne 5 ] \
  || [ -z "$naming" ] || [ -z "$pg_restore" ] || [ -z "$sqlite_restore" ] \
  || [ -z "$pg_backup" ] || [ -z "$sqlite_backup" ]; then
  echo "test-restore-doc: expected five guarded blocks in the README (naming, PostgreSQL and SQLite restore, PostgreSQL and SQLite backup)" >&2
  exit 1
fi

# Mock docker. MOCK_EXISTING is a colon-separated list of glob patterns for names that exist
# before the run. Volumes created by `compose up` are recorded in MOCK_STATE. A mount of a
# volume that is neither existing nor created is logged as AUTOCREATE, because Docker would
# create it silently.
cat > "$mock/docker" <<'EOF'
#!/usr/bin/env bash
set -f
echo "docker $*" >> "$MOCK_LOG"
exists() {
  local IFS=: p
  for p in ${MOCK_EXISTING:-}; do
    case "$1" in $p) return 0 ;; esac
  done
  return 1
}
in_created() { grep -qx -- "$1" "$MOCK_STATE" 2>/dev/null; }
case "$1" in
  ps)
    [ -z "${MOCK_PS_FAIL:-}" ] || exit 1
    ;;
  compose)
    [ -z "${MOCK_COMPOSE_FAIL:-}" ] || exit 1
    proj=""; prev=""
    for a in "$@"; do
      if [ "$prev" = "-p" ]; then proj=$a; fi
      prev=$a
    done
    names="${proj}_hatid-data"
    case "$*" in *postgres*) names="${proj}_pgdata
${proj}_hatid-data" ;; esac
    while IFS= read -r n; do
      [ "$n" != "${MOCK_SKIP_VOLUME:-}" ] || continue
      printf '%s\n' "$n" >> "$MOCK_STATE"
    done <<< "$names"
    ;;
  volume|network)
    [ -z "${MOCK_LS_ENGINE_FAIL:-}" ] || exit 1
    name=""; label=0
    for a in "$@"; do
      case "$a" in
        name=^*\$) name=${a#name=^}; name=${name%\$} ;;
        label=*) label=1 ;;
      esac
    done
    if [ -n "$name" ]; then
      if [ "$label" = 1 ]; then
        in_created "$name" && echo "$name"
      else
        { exists "$name" || in_created "$name"; } && echo "$name"
      fi
    elif [ "$label" = 1 ]; then
      cat "$MOCK_STATE" 2>/dev/null || true
    fi
    ;;
  run)
    vol=""; prev=""
    for a in "$@"; do
      if [ "$prev" = "-v" ]; then vol=${a%%:*}; fi
      prev=$a
    done
    if [ -n "$vol" ] && ! exists "$vol" && ! in_created "$vol"; then
      echo "AUTOCREATE $vol" >> "$MOCK_LOG"
      exit 0
    fi
    case "$*" in
      *"ls -A /data"*)
        [ -z "${MOCK_LS_FAIL:-}" ] || exit 1
        [ -z "${MOCK_LISTING:-}" ] || echo "$MOCK_LISTING"
        ;;
      *"-cpf -"*)
        echo "ARCHIVE $vol" >> "$MOCK_LOG"
        printf 'archive-bytes'
        [ "$vol" != "${MOCK_FAIL_ARCHIVE:-}" ] || exit 1
        ;;
      *"-xpf -"*)
        cat > /dev/null
        echo "EXTRACT $vol" >> "$MOCK_LOG"
        [ "$vol" != "${MOCK_FAIL_EXTRACT:-}" ] || exit 1
        ;;
    esac
    ;;
esac
exit 0
EOF
chmod +x "$mock/docker"

failures=0
status=0
out=""

# run_block <block file> [VAR=value ...]: sets status and out; the mock log and created-volume
# state are reset for every run. Later VAR=value arguments override the defaults.
run_block() {
  local file=$1
  shift
  : > "$log"
  : > "$state"
  status=0
  out=$(env -i HOME="$HOME" PATH="$mock:$PATH" PGIMG=postgres:17 BACKUP_DIR="$backup" \
    MOCK_LOG="$log" MOCK_STATE="$state" "$@" bash "$file" 2>&1) || status=$?
}

# check <description> <0 if the condition holds>. Prints the name of the check only.
check() {
  if [ "$2" -eq 0 ]; then
    echo "ok   - $1"
  else
    echo "FAIL - $1" >&2
    failures=$((failures + 1))
  fi
}

has() { printf '%s' "$out" | grep -q -- "$1"; }
logged() { grep -q -- "$1" "$log"; }
no_autocreate() { ! logged AUTOCREATE; }
fresh() { rm -rf "$1"; mkdir "$1"; }

# Naming check: "is unused" only when every check succeeds.
run_block "$naming" NEW=hatid-restore-test
check "naming: unused name passes" "$([ "$status" -eq 0 ] && has 'is unused' && echo 0 || echo 1)"

run_block "$naming" NEW=hatid-restore-test MOCK_PS_FAIL=1
check "naming: failed docker ps does not print unused" "$([ "$status" -ne 0 ] && ! has 'is unused' && echo 0 || echo 1)"

run_block "$naming" NEW=hatid-restore-test MOCK_EXISTING='*_pgdata'
check "naming: existing volume name fails as in use" "$([ "$status" -ne 0 ] && ! has 'is unused' && echo 0 || echo 1)"

run_block "$naming" NEW=hatid-restore-test MOCK_EXISTING='*_default'
check "naming: existing network name fails as in use" "$([ "$status" -ne 0 ] && ! has 'is unused' && echo 0 || echo 1)"

run_block "$naming" NEW=hatid-restore-test MOCK_LS_ENGINE_FAIL=1
check "naming: failed volume or network lookup does not print unused" "$([ "$status" -ne 0 ] && ! has 'is unused' && echo 0 || echo 1)"

# PostgreSQL restore: the project is created, each volume is verified to belong to it before any
# mount, and both extractions must succeed.
pg=hatid-restore-test
run_block "$pg_restore" NEW=$pg
check "pg restore: all steps succeed" \
  "$([ "$status" -eq 0 ] && logged "EXTRACT ${pg}_pgdata" && logged "EXTRACT ${pg}_hatid-data" && no_autocreate && echo 0 || echo 1)"

run_block "$pg_restore" NEW=$pg MOCK_COMPOSE_FAIL=1
check "pg restore: failed project create stops before any mount" \
  "$([ "$status" -ne 0 ] && has 'restore stopped' && ! logged 'docker run' && no_autocreate && echo 0 || echo 1)"

run_block "$pg_restore" NEW=$pg MOCK_SKIP_VOLUME=${pg}_pgdata
check "pg restore: missing pgdata volume is not auto-created" \
  "$([ "$status" -ne 0 ] && has 'restore stopped' && ! logged 'EXTRACT' && no_autocreate && echo 0 || echo 1)"

run_block "$pg_restore" NEW=$pg MOCK_SKIP_VOLUME=${pg}_hatid-data
check "pg restore: missing hatid-data volume is not auto-created" \
  "$([ "$status" -ne 0 ] && ! logged 'EXTRACT' && no_autocreate && echo 0 || echo 1)"

run_block "$pg_restore" NEW=$pg MOCK_LS_FAIL=1
check "pg restore: failed empty-volume check extracts nothing" \
  "$([ "$status" -ne 0 ] && ! logged 'EXTRACT' && has 'restore stopped' && echo 0 || echo 1)"

run_block "$pg_restore" NEW=$pg MOCK_LISTING=existing-file
check "pg restore: non-empty volume extracts nothing" \
  "$([ "$status" -ne 0 ] && ! logged 'EXTRACT' && has 'restore stopped' && echo 0 || echo 1)"

run_block "$pg_restore" NEW=$pg MOCK_FAIL_EXTRACT=${pg}_pgdata
check "pg restore: failed pgdata extraction stops the restore" \
  "$([ "$status" -ne 0 ] && has 'restore stopped' && ! logged "EXTRACT ${pg}_hatid-data" && echo 0 || echo 1)"

rm -f "$backup/pgdata.tar"
run_block "$pg_restore" NEW=$pg
check "pg restore: missing pgdata archive stops before the next extraction" \
  "$([ "$status" -ne 0 ] && has 'restore stopped' && ! logged "EXTRACT ${pg}_hatid-data" && echo 0 || echo 1)"
printf 'pgdata' > "$backup/pgdata.tar"

# SQLite restore: the same guarantees for the single volume.
run_block "$sqlite_restore" NEW=$pg
check "sqlite restore: all steps succeed" \
  "$([ "$status" -eq 0 ] && logged "EXTRACT ${pg}_hatid-data" && no_autocreate && echo 0 || echo 1)"

run_block "$sqlite_restore" NEW=$pg MOCK_COMPOSE_FAIL=1
check "sqlite restore: failed project create stops before any mount" \
  "$([ "$status" -ne 0 ] && has 'restore stopped' && ! logged 'docker run' && no_autocreate && echo 0 || echo 1)"

run_block "$sqlite_restore" NEW=$pg MOCK_SKIP_VOLUME=${pg}_hatid-data
check "sqlite restore: missing volume is not auto-created" \
  "$([ "$status" -ne 0 ] && ! logged 'EXTRACT' && no_autocreate && echo 0 || echo 1)"

run_block "$sqlite_restore" NEW=$pg MOCK_LS_FAIL=1
check "sqlite restore: failed empty-volume check extracts nothing" \
  "$([ "$status" -ne 0 ] && ! logged 'EXTRACT' && has 'restore stopped' && echo 0 || echo 1)"

run_block "$sqlite_restore" NEW=$pg MOCK_FAIL_EXTRACT=${pg}_hatid-data
check "sqlite restore: failed extraction stops the restore" \
  "$([ "$status" -ne 0 ] && has 'restore stopped' && echo 0 || echo 1)"

# PostgreSQL backup: both source volumes must exist, and a failed archive is never renamed.
pgout="$work/pg-out"
fresh "$pgout"
run_block "$pg_backup" BACKUP_DIR="$pgout" MOCK_EXISTING='hatid-postgres_*'
check "pg backup: both archives are written" \
  "$([ "$status" -eq 0 ] && [ -f "$pgout/pgdata.tar" ] && [ -f "$pgout/hatid-data.tar" ] && [ ! -e "$pgout/hatid-data.tar.partial" ] && echo 0 || echo 1)"

fresh "$pgout"
run_block "$pg_backup" BACKUP_DIR="$pgout" MOCK_EXISTING='hatid-postgres_*' MOCK_FAIL_ARCHIVE=hatid-postgres_pgdata
check "pg backup: failed pgdata archive is not renamed and stops" \
  "$([ "$status" -ne 0 ] && [ ! -e "$pgout/pgdata.tar" ] && ! logged 'ARCHIVE hatid-postgres_hatid-data' && echo 0 || echo 1)"

fresh "$pgout"
run_block "$pg_backup" BACKUP_DIR="$pgout" MOCK_EXISTING='hatid-postgres_hatid-data'
check "pg backup: missing source volume is not auto-created" \
  "$([ "$status" -ne 0 ] && ! logged 'ARCHIVE' && no_autocreate && [ ! -e "$pgout/pgdata.tar" ] && echo 0 || echo 1)"

# SQLite backup: the same guarantees for its one source volume.
sqout="$work/sqlite-out"
fresh "$sqout"
run_block "$sqlite_backup" BACKUP_DIR="$sqout" MOCK_EXISTING='hatid_hatid-data'
check "sqlite backup: archive is written" \
  "$([ "$status" -eq 0 ] && [ -f "$sqout/hatid-data.tar" ] && echo 0 || echo 1)"

fresh "$sqout"
run_block "$sqlite_backup" BACKUP_DIR="$sqout" MOCK_EXISTING='hatid_hatid-data' MOCK_FAIL_ARCHIVE=hatid_hatid-data
check "sqlite backup: failed archive is not renamed" \
  "$([ "$status" -ne 0 ] && [ ! -e "$sqout/hatid-data.tar" ] && echo 0 || echo 1)"

fresh "$sqout"
run_block "$sqlite_backup" BACKUP_DIR="$sqout"
check "sqlite backup: missing source volume is not auto-created" \
  "$([ "$status" -ne 0 ] && ! logged 'ARCHIVE' && no_autocreate && [ ! -e "$sqout/hatid-data.tar" ] && echo 0 || echo 1)"

if [ "$failures" -ne 0 ]; then
  echo "test-restore-doc: $failures check(s) failed" >&2
  exit 1
fi
echo "test-restore-doc: all checks passed"
