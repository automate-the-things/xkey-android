#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Shows on an emulator that a run of the device tests leaves the settings of the
# app alone, also when it is killed. Usage: ./scripts/settings-isolation-test.sh <emulator serial>
#
# Install the debug app and its test APK first. The phases are the tests of
# SettingsIsolationInstrumentedTest, each in a run of its own; "restore" always runs.

set -euo pipefail

APP="com.automatethethings.xkey.debug"
CLASS="com.automatethethings.xkey.settings.SettingsIsolationInstrumentedTest"
RUNNER="$APP.test/com.automatethethings.xkey.XKeyTestRunner"
RUN_PREFIX="xkey-test-run-settings-"
WRITTEN="settingsIsolationPhase=written"

fail() {
    echo "FAILED: $*" >&2
    exit 1
}

[ $# -eq 1 ] || fail "usage: $0 <emulator serial>"
SERIAL="$1"
case "$SERIAL" in
    emulator-[0-9]*) ;;
    *) fail "$SERIAL is not the serial of an emulator" ;;
esac

on_device() {
    adb -s "$SERIAL" shell "$@" </dev/null
}

[ "$(on_device getprop ro.boot.qemu | tr -d '\r')" = 1 ] || fail "$SERIAL does not run as an emulator"
for package in "$APP" "$APP.test"; do
    on_device pm path "$package" >/dev/null || fail "$package is not installed on $SERIAL"
done

OUT="$(mktemp -d)"

# instrument <phase> <app|run>
instrument() {
    on_device am instrument -w -r -e settings "$2" -e settingsIsolationPhase "$1" \
        -e class "$CLASS#$1" "$RUNNER"
}

# A skipped test also ends with OK, so its status codes (-3 and -4) are looked for.
phase() {
    local log="$OUT/$1.log"
    echo "phase $1 (settings $2)"
    instrument "$1" "$2" >"$log" 2>&1 || true
    if ! grep -q '^OK (1 test)' "$log" || grep -Eq '^INSTRUMENTATION_STATUS_CODE: -[1-4]' "$log"; then
        tail -n 30 "$log" >&2
        return 1
    fi
}

# The settings that runs keep for themselves, one name a line.
leftovers() {
    on_device run-as "$APP" ls cache shared_prefs | tr -d '\r' | grep "^$RUN_PREFIX" || true
}

killed_phase() {
    local log="$OUT/killed.log" run waited=0
    echo "phase killed (settings run)"
    instrument killed run >"$log" 2>&1 &
    run=$!
    until grep -q "$WRITTEN" "$log"; do
        if ! kill -0 "$run" 2>/dev/null || [ "$waited" -ge 120 ]; then
            tail -n 30 "$log" >&2
            on_device am force-stop "$APP"
            fail "the phase killed did not get as far as its writes"
        fi
        sleep 1
        waited=$((waited + 1))
    done
    on_device am force-stop "$APP"
    wait "$run" || true
    [ -n "$(leftovers)" ] || fail "the killed run left nothing, so the next phase would show nothing"
}

finish() {
    local status=$?
    trap - EXIT
    phase restore app || { echo "FAILED: the phase restore" >&2; status=1; }
    rm -rf -- "${OUT:?}"
    [ "$status" -ne 0 ] || echo "OK: the settings of the app outlasted a finished and a killed run"
    exit "$status"
}
trap finish EXIT

phase seed app || fail "the phase seed"
phase write run || fail "the phase write"
[ -z "$(leftovers)" ] || fail "a run that finished left settings: $(leftovers)"
phase check app || fail "the phase check after a run that finished"
killed_phase
phase check app || fail "the phase check after a run that was killed"
[ -z "$(leftovers)" ] || fail "the run after a killed one left its settings: $(leftovers)"
