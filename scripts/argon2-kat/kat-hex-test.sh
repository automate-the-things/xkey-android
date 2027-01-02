#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tests the fixture hex decoder SignalKat uses (KatHex.java): a trailing digit
# or a non-hex character must be refused, not dropped. Needs only a JDK, not
# the Signal AAR; signal-jni-kat.sh runs it before it derives anything.
#
# usage: kat-hex-test.sh [<work-dir>]
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
if [ $# -ge 1 ]; then
    work=$1
    mkdir -p "$work"
else
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
fi
mkdir -p "$work/kathex"
javac -d "$work/kathex" "$here/KatHex.java" "$here/KatHexTest.java"
java -cp "$work/kathex" KatHexTest
