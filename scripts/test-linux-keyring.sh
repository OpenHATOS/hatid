#!/usr/bin/env bash
# Runs the real Linux Secret Service round trip in a throwaway session.
#
# It builds a private root with HOME, XDG_CONFIG_HOME, XDG_DATA_HOME, XDG_CACHE_HOME, XDG_RUNTIME_DIR
# and a bus socket inside it. It starts a private dbus-daemon session bus and a gnome-keyring-daemon
# unlocked with a random password that this script generates. It then runs the opt-in test
# crates/hatid-cli/tests/linux_keyring.rs under a cleared environment. The user's session bus, keyring,
# HOME and XDG directories are never read or written. The test refuses to run outside this root.
#
# Usage: scripts/test-linux-keyring.sh [--check] [LOG_DIR]
#   --check   print the prerequisites and their status, then exit. Starts nothing.
#   LOG_DIR   where the run log is kept (default: <repo>/target/linux-keyring-check).
#
# Environment:
#   CARGO_TARGET_DIR          shared target directory for the build (optional)
#   CARGO_HOME, RUSTUP_HOME   toolchain and registry homes (default: ~/.cargo, ~/.rustup)
#   HATID_KEYRING_NO_SLICE=1  do not run cargo under systemd-run --slice=builds.slice
#
# Exit status: 0 the round trip passed; 1 the test failed or did not report ok; 2 a prerequisite or
# the isolated setup is missing.
set -uo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

check_only=0
if [[ "${1:-}" == "--check" ]]; then
    check_only=1
    shift
fi
log_dir="${1:-$repo/target/linux-keyring-check}"

fail() {
    echo "test-linux-keyring: $*" >&2
    exit 2
}

[[ "$(uname -s)" == "Linux" ]] || fail "Linux only: the Secret Service is a Linux D-Bus service"

real_home="${HOME:?HOME must be set}"
cargo_home="${CARGO_HOME:-$real_home/.cargo}"
rustup_home="${RUSTUP_HOME:-$real_home/.rustup}"
cargo_bin="$cargo_home/bin/cargo"
[[ -x "$cargo_bin" ]] || fail "cargo not found at $cargo_bin (set CARGO_HOME)"

for tool in dbus-daemon gnome-keyring-daemon secret-tool; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        fail "missing $tool: install dbus-daemon, gnome-keyring and libsecret tools (see docs/linux-keyring-check.md)"
    fi
done

# The toolchain, the linker and the standard tools, but not the user's ~/.local/bin wrappers.
iso_path="$cargo_home/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

if [[ "$check_only" == 1 ]]; then
    echo "prerequisites:"
    echo "  cargo: $cargo_bin"
    echo "  dbus-daemon: $(command -v dbus-daemon)"
    echo "  gnome-keyring-daemon: $(command -v gnome-keyring-daemon)"
    echo "  secret-tool: $(command -v secret-tool)"
    echo "  systemd-run: $(command -v systemd-run || echo 'not found (cargo runs without builds.slice)')"
    exit 0
fi

# Cargo runs inside the builds slice, as the other Rust gates do. Only the scope is started with the
# caller's environment; everything the test sees is set again below.
if [[ -z "${HATID_KEYRING_IN_SCOPE:-}" && -z "${HATID_KEYRING_NO_SLICE:-}" ]] && command -v systemd-run >/dev/null 2>&1; then
    export HATID_KEYRING_IN_SCOPE=1
    exec systemd-run --user --scope --quiet --collect --slice=builds.slice "$repo/scripts/test-linux-keyring.sh" "$@"
fi

mkdir -p "$log_dir" || fail "cannot create the log directory"
run_log="$log_dir/cargo-test.log"

root="$(mktemp -d "${TMPDIR:-/tmp}/hatid-linux-keyring.XXXXXX")" || fail "cannot create a temporary root"
mkdir -p "$root/home" "$root/config" "$root/data" "$root/cache" "$root/bin" || fail "cannot create the root"
mkdir -m 700 "$root/run" || fail "cannot create the runtime directory"

dbus_pid=""
gk_pid=""
# Runs once, from the EXIT trap below, with the status the run ends with.
# shellcheck disable=SC2329
cleanup() {
    local status=$?
    # Only the processes this script started, by the pids it recorded.
    for pid in $gk_pid $dbus_pid; do
        kill "$pid" 2>/dev/null
    done
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        alive=0
        for pid in $gk_pid $dbus_pid; do
            kill -0 "$pid" 2>/dev/null && alive=1
        done
        [[ "$alive" == 0 ]] && break
        sleep 0.2
    done
    if [[ -n "${HATID_KEYRING_KEEP:-}" ]]; then
        echo "test-linux-keyring: kept the throwaway root for diagnosis: $root (daemons stopped)" >&2
    else
        rm -rf -- "$root"
    fi
    exit "$status"
}
# An interrupt ends the run with 130 (INT) or 143 (TERM). The signal traps only set that status; the
# EXIT trap runs the cleanup once, with the status it sees, so the owned daemons and the root are
# removed on a pass, a failure and an interrupt alike, and a nonzero status is kept.
trap 'exit 130' INT
trap 'exit 143' TERM
trap cleanup EXIT

# Runs a command with the throwaway environment (the bus address is added by the caller when needed).
isolated() {
    env -i \
        PATH="$iso_path" \
        HOME="$root/home" \
        XDG_CONFIG_HOME="$root/config" \
        XDG_DATA_HOME="$root/data" \
        XDG_CACHE_HOME="$root/cache" \
        XDG_RUNTIME_DIR="$root/run" \
        "$@"
}

# 1. The private session bus, on a socket inside the private runtime directory.
bus_out="$root/dbus.out"
isolated dbus-daemon --session --fork --nopidfile --print-address=1 --print-pid=1 \
    --address="unix:path=$root/run/bus" >"$bus_out" 2>"$root/dbus.err"
bus_addr="$(sed -n 1p "$bus_out")"
dbus_pid="$(sed -n 2p "$bus_out")"
case "$bus_addr" in
    "unix:path=$root/run/bus"*) ;;
    *) fail "the private session bus did not start (see $root/dbus.err, removed on exit)" ;;
esac
[[ "$dbus_pid" =~ ^[0-9]+$ ]] || fail "the private session bus reported no pid"

# 2. The Secret Service, unlocked with a random password that is only ever on this pipe.
password="$(head -c 32 /dev/urandom | base64 -w0)"
printf '%s' "$password" | isolated DBUS_SESSION_BUS_ADDRESS="$bus_addr" \
    gnome-keyring-daemon --unlock --components=secrets >"$root/keyring.out" 2>"$root/keyring.err"
unlock_status=$?

find_keyring_pid() {
    local proc pid cmd
    for proc in /proc/[0-9]*; do
        pid="${proc#/proc/}"
        [[ -r "$proc/environ" ]] || continue
        if tr '\0' '\n' <"$proc/environ" 2>/dev/null | grep -qxF "XDG_RUNTIME_DIR=$root/run"; then
            cmd="$(tr '\0' ' ' <"$proc/cmdline" 2>/dev/null)"
            if [[ "$cmd" == *gnome-keyring-d* ]]; then
                echo "$pid"
                return 0
            fi
        fi
    done
    return 1
}
if [[ "$unlock_status" == 0 ]]; then
    gk_pid="$(find_keyring_pid)" || gk_pid=""
fi
[[ "$unlock_status" == 0 && -n "$gk_pid" ]] || fail "the private keyring did not unlock (see $root/keyring.err, removed on exit)"

# 3. The round trip. The test refuses to run unless it is in this root, on this bus.
target_env=()
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    target_env=(CARGO_TARGET_DIR="$CARGO_TARGET_DIR")
fi
echo "running the opt-in round trip in the throwaway root"
(
    cd "$repo" || exit 2
    isolated \
        CARGO_HOME="$cargo_home" \
        RUSTUP_HOME="$rustup_home" \
        DBUS_SESSION_BUS_ADDRESS="$bus_addr" \
        CARGO_BUILD_JOBS=2 \
        TERM=dumb \
        HATID_TEST_LINUX_KEYRING=1 \
        HATID_TEST_KEYRING_ROOT="$root" \
        "${target_env[@]}" \
        "$cargo_bin" test -p hatid-cli --locked --test linux_keyring -- --nocapture --test-threads=1
) >"$run_log" 2>&1
test_status=$?

# The random password must never reach a log. Check every file this run wrote, then keep the daemon
# stderr next to the run log (it is checked first, so a leak is never copied out).
leaked=0
for file in "$run_log" "$root/dbus.err" "$root/keyring.err" "$root/keyring.out"; do
    if [[ -f "$file" ]] && grep -qF -- "$password" "$file"; then
        leaked=1
    fi
done
if [[ "$leaked" == 0 ]]; then
    cp "$root/dbus.err" "$log_dir/dbus-daemon-stderr.log" 2>/dev/null
    cp "$root/keyring.err" "$log_dir/keyring-daemon-stderr.log" 2>/dev/null
fi
unset password

if [[ "$leaked" == 1 ]]; then
    echo "test-linux-keyring: the unlock password reached a log; the log is not to be shared" >&2
    exit 1
fi
if [[ "$test_status" != 0 ]]; then
    echo "test-linux-keyring: the round trip FAILED (cargo exit $test_status); log: $run_log" >&2
    exit 1
fi
if ! grep -q '^test linux_secret_service_round_trip \.\.\. ok$' "$run_log" ||
    ! grep -q '^test result: ok\. 1 passed; 0 failed' "$run_log"; then
    echo "test-linux-keyring: the round-trip test did not report ok; log: $run_log" >&2
    exit 1
fi
if grep -q 'skipping: set HATID_TEST_LINUX_KEYRING' "$run_log"; then
    echo "test-linux-keyring: the test skipped although the opt-in was set; log: $run_log" >&2
    exit 1
fi

echo "PASS: the Linux Secret Service round trip ran against the throwaway keyring"
echo "log: $run_log"
exit 0
