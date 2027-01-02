#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tests scripts/release-version.sh: the versionName and versionCode of each
# release tag, a code that rises in semver order across a release sequence,
# and the refusal of every tag outside the mapping (bash, offline).
set -euo pipefail

cd "$(dirname "$0")/.."
script=scripts/release-version.sh
failures=0

bad() { echo "FAIL: $*" >&2; failures=$((failures + 1)); }

# expect <tag> <versionName> <versionCode>
expect() {
	local out
	if ! out=$("$script" "$1" 2> /dev/null); then
		bad "$1: refused, expected versionCode $3"
		return
	fi
	[ "$out" = "versionName=$2"$'\n'"versionCode=$3" ] \
		|| bad "$1: got '${out//$'\n'/ }', expected versionName=$2 versionCode=$3"
}

# refuse <tag>...: exit 1, nothing on stdout, a message on stderr.
refuse() {
	local tag out err status
	for tag in "$@"; do
		err=$(mktemp)
		set +e
		out=$("$script" "$tag" 2> "$err")
		status=$?
		set -e
		[ "$status" -eq 1 ] || bad "'$tag': exit $status, expected 1"
		[ -z "$out" ] || bad "'$tag': printed '$out' on stdout while refusing"
		[ -s "$err" ] || bad "'$tag': refused without a message"
		rm -f "$err"
	done
}

expect v0.1.0-alpha 0.1.0-alpha 1000000
expect v0.1.1-alpha 0.1.1-alpha 1001000
expect v0.1.1-alpha.2 0.1.1-alpha.2 1001002
expect v0.1.1 0.1.1 1001999
expect v1.2.3 1.2.3 102003999
expect v0.0.0-alpha.1 0.0.0-alpha.1 1
expect v20.99.999 20.99.999 2099999999
expect v0.0.1-alpha.899 0.0.1-alpha.899 1899

# A release sequence in semver order: each code is above the one before.
prev=0
for tag in v0.0.1-alpha v0.0.1-alpha.1 v0.0.1-alpha.899 v0.0.1 v0.0.2-alpha \
	v0.1.0-alpha v0.1.0 v0.1.1-alpha v0.2.0 v0.99.999 v1.0.0-alpha v1.0.0 v20.0.0; do
	code=$("$script" "$tag" | awk -F= '$1 == "versionCode" { print $2 }')
	[ "$code" -gt "$prev" ] || bad "$tag: versionCode $code does not rise above $prev"
	prev=$code
done

refuse "" v 0.1.0 v0.1 v0.1.0.1 v0.1.0-beta v0.1.0-rc.1 v0.1.0-alpha. \
	v0.1.0-alpha.0 v0.1.0-alpha.900 v0.1.0-alpha.01 v01.0.0 v0.01.0 v0.0.01 \
	v21.0.0 v0.100.0 v0.0.1000 v99999999999999999999.0.0 v0.0.0-alpha \
	"v0.1.0-alpha " " v0.1.0" $'v0.1.0\nv0.2.0' V0.1.0

set +e
"$script" > /dev/null 2>&1
status=$?
"$script" v0.1.0 v0.2.0 > /dev/null 2>&1
status2=$?
set -e
[ "$status" -eq 1 ] || bad "no argument: exit $status, expected 1"
[ "$status2" -eq 1 ] || bad "two arguments: exit $status2, expected 1"

if [ "$failures" -ne 0 ]; then
	echo "release-version-test: $failures failure(s)" >&2
	exit 1
fi
echo "release-version-test: ok"
