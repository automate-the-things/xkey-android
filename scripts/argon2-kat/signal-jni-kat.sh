#!/usr/bin/env bash
# Reproduces the PIN and vault vectors in
# app/src/test/resources/argon2-kat/vectors.json with Signal's Argon2 Android
# library 13.1 itself: the unmodified x86_64 libargon2.so from the 13.1 AAR,
# loaded by a host JVM through bionic_libc_shim.c, called through the AAR's
# own Java API exactly as PinHasher called it before the move to Bouncy
# Castle (SignalKat.java).
#
# usage: signal-jni-kat.sh <argon2-13.1.aar> <work-dir>
# Needs: x86_64 Linux with glibc, gcc, unzip, a JDK (javac, java).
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
javac -d "$work/classes" -cp "$work/aar/classes.jar" "$here/SignalKat.java"

kat() {
    LD_LIBRARY_PATH="$work/shim" java -Djava.library.path="$work/native" \
        -cp "$work/classes:$work/aar/classes.jar" SignalKat "$1" "$2"
}

fail=0
check() {
    local name=$1 input=$2 salt=$3 want=$4 got
    got=$(kat "$input" "$salt")
    if [ "$got" = "$want" ]; then
        echo "ok   $name"
    else
        echo "FAIL $name: signal $got, fixture $want"
        fail=1
    fi
}

check pin-6-ascii 323436383130 000102030405060708090a0b0c0d0e0f \
    79b13e4a82ebbba314b30645a7b2c994fff6c26598937616d12eb87e118440ee
check pin-63-utf8 "4772c3bcc39f652de282ac2d$(printf '37%.0s' $(seq 1 51))" \
    f0efeeedecebeae9e8e7e6e5e4e3e2e1 \
    b9b4dcb0323e8fb85ebc4b4046122854d4ea73dc2a1bb247d9a1a0676f0285d0
check vault-passphrase \
    636f727265637420686f727365206261747465727920737461706c6520e29c93207661756c74 \
    a5a5a5a5a5a5a5a55a5a5a5a5a5a5a5a \
    f0e753968b612bf34041cbb0e7236773f1f6e9a9f2a10a1c172b3e6b79790a9d
exit $fail
