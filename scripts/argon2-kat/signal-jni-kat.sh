#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Reproduces the PIN and vault vectors in
# app/src/test/resources/argon2-kat/vectors.json with Signal's Argon2 Android
# library 13.1 itself: the unmodified x86_64 libargon2.so from the 13.1 AAR,
# loaded by a host JVM through bionic_libc_shim.c, called through the AAR's
# own Java API exactly as PinHasher called it before the move to Bouncy
# Castle (SignalKat.java).
#
# usage: signal-jni-kat.sh <argon2-13.1.aar> <work-dir>
# Needs: x86_64 Linux with glibc, gcc, unzip, jq, a JDK (javac, java).
set -euo pipefail

AAR_SHA256=0f686ccff0d4842bfcc74d92e8dc780a5f159b9376e37a1189fabbcdac458bef
SO_SHA256=9942363b4d557e53087ec6199b8ce9ad74bdb71c52bf5b4495709494c8105149

if [ $# -ne 2 ]; then
    echo "usage: $0 <argon2-13.1.aar> <work-dir>" >&2
    exit 2
fi
aar=$1
work=$2
here=$(cd "$(dirname "$0")" && pwd)

echo "$AAR_SHA256  $aar" | sha256sum -c --quiet
mkdir -p "$work/aar" "$work/shim" "$work/native" "$work/classes"
unzip -q -o "$aar" classes.jar jni/x86_64/libargon2.so -d "$work/aar"
echo "$SO_SHA256  $work/aar/jni/x86_64/libargon2.so" | sha256sum -c --quiet
cp "$work/aar/jni/x86_64/libargon2.so" "$work/native/"

gcc -std=gnu11 -O1 -fPIC -shared -fno-builtin -Wl,-soname,libc.so \
    -Wl,--version-script="$here/libc.map" "$here/bionic_libc_shim.c" \
    -o "$work/shim/libc.so" -ldl
for lib in libm.so libdl.so libstdc++.so; do
    : | gcc -x c -shared -fPIC -Wl,-soname,$lib - -o "$work/shim/$lib"
done
# The fixture decoder refuses malformed hex before any record is checked.
"$here/kat-hex-test.sh" "$work"
javac -d "$work/classes" -cp "$work/aar/classes.jar" "$here/SignalKat.java" "$here/KatHex.java"

kat() {
    LD_LIBRARY_PATH="$work/shim" java -Djava.library.path="$work/native" \
        -cp "$work/classes:$work/aar/classes.jar" SignalKat "$1" "$2"
}

# Every PIN and passphrase record in the committed fixture, checked against
# its own tag: the file the unit tests read, not a copy of it.
vectors="$here/../../app/src/test/resources/argon2-kat/vectors.json"
records=$(jq -r '.vectors[]
    | select(.kind == "pin" or .kind == "passphrase")
    | [.name, .inputUtf8Hex, .salt, .tag, .iterations, .memoryKiB, .parallelism, .tagLength]
    | @tsv' "$vectors")
if [ -z "$records" ]; then
    echo "FAIL no pin or passphrase records in $vectors" >&2
    exit 1
fi

fail=0
while IFS=$'\t' read -r name input salt want iterations memory lanes length; do
    # SignalKat derives with the stored parameters only.
    if [ "$iterations/$memory/$lanes/$length" != "3/65536/4/32" ]; then
        echo "FAIL $name: parameters $iterations/$memory/$lanes/$length, SignalKat derives 3/65536/4/32"
        fail=1
        continue
    fi
    # SignalKat refuses an input or salt that is not whole hex bytes.
    if ! got=$(kat "$input" "$salt" </dev/null); then
        echo "FAIL $name: SignalKat refused the record (see above)"
        fail=1
        continue
    fi
    if [ "$got" = "$want" ]; then
        echo "ok   $name"
    else
        echo "FAIL $name: signal $got, fixture $want"
        fail=1
    fi
done <<<"$records"
exit $fail
