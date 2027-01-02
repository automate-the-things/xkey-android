#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Checks the app's own native library in a built APK (make release-check runs it
# on the release APK): it is there for exactly the four ABIs the app is built
# for, each copy is aligned for 16 KiB memory pages in the ELF file and in the
# APK, and each exports its JNI function and nothing else. Libraries that come
# with a dependency are not looked at.
#
# usage: native-lib-check.sh <apk>
# Needs: the JDK's jar, and the pinned NDK and build-tools in ANDROID_HOME.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/tool-pins.sh
. "$root/scripts/tool-pins.sh"

lib=libxkey_argon2.so
abis="arm64-v8a armeabi-v7a x86 x86_64"
export_name=Java_com_automatethethings_xkey_pin_NativeArgon2_hash
page=16384

fail() { echo "native-lib-check: $*" >&2; exit 1; }

[ $# -eq 1 ] || { echo "usage: $0 <apk>" >&2; exit 2; }
[ -f "$1" ] || fail "no such file: $1"
apk=$(readlink -f "$1")
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
[ -n "$sdk" ] || fail "ANDROID_HOME is not set"
llvm=$sdk/ndk/$ANDROID_NDK/toolchains/llvm/prebuilt/linux-x86_64/bin
zipalign=$sdk/build-tools/$ANDROID_BUILD_TOOLS/zipalign
for tool in "$llvm/llvm-readelf" "$llvm/llvm-nm" "$zipalign"; do
	[ -x "$tool" ] || fail "$tool is not there (versions: scripts/tool-pins.sh)"
done
command -v jar > /dev/null || fail "jar is not on PATH (it ships with the JDK)"

work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT

entries=$(jar tf "$apk") || fail "$apk cannot be read"
found=$(printf '%s\n' "$entries" | sed -n "s|^lib/\([^/]*\)/$lib\$|\1|p" | LC_ALL=C sort | paste -sd ' ')
[ "$found" = "$abis" ] || fail "$lib is in $apk for '$found', not for '$abis'"

(cd "$work" && jar xf "$apk" lib)
for abi in $abis; do
	so=$work/lib/$abi/$lib
	aligned=$("$llvm/llvm-readelf" -lW "$so" | awk '$1 == "LOAD" { print $NF }')
	[ -n "$aligned" ] || fail "$abi/$lib has no LOAD segment"
	for value in $aligned; do
		[ $((value)) -ge "$page" ] || fail "$abi/$lib has a LOAD segment aligned to $((value)) bytes, not to $page"
	done
	exported=$("$llvm/llvm-nm" -D --defined-only --format=just-symbols "$so" | paste -sd ' ')
	[ "$exported" = "$export_name" ] || fail "$abi/$lib exports '$exported', not only $export_name"
done

# zipalign reads a whole APK. Its line for an entry says (OK), (OK - compressed)
# or (BAD - offset); a compressed library cannot be mapped from the APK.
"$zipalign" -c -v -P $((page / 1024)) 4 "$apk" > "$work/zipalign.txt" 2>&1 || true
for abi in $abis; do
	line=$(grep -F " lib/$abi/$lib " "$work/zipalign.txt") || fail "zipalign does not name lib/$abi/$lib: $(tail -n 3 "$work/zipalign.txt")"
	case $line in
		*"(OK)") ;;
		*) fail "lib/$abi/$lib is not aligned to $page bytes in $apk: $line" ;;
	esac
done
echo "native-lib-check: $lib is in $apk for $abis, aligned to $page bytes, and exports only $export_name"
