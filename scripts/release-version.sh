#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# release-version.sh <tag>: print the Android versionName and versionCode of a
# release tag, as versionName=<name> and versionCode=<code> lines. Exit 0 ok,
# 1 for a tag outside the mapping (nothing is printed on stdout then).
#
# The mapping is docs/play-store/versioning.md:
#   vMAJOR.MINOR.PATCH[-alpha[.N]]
#   versionName = the tag without its leading v
#   versionCode = MAJOR*100000000 + MINOR*1000000 + PATCH*1000 + S
#   S = 0 for -alpha, N for -alpha.N (1-899), 999 for a final release
# so the code rises with the version in semver order and is never reused, and
# stays within Google Play's limit of 2100000000.
set -euo pipefail

fail() { echo "release-version: $*" >&2; exit 1; }

[ "$#" -eq 1 ] || fail "usage: release-version.sh <tag>, e.g. v0.1.1-alpha"
tag=$1

# No leading zeros, so two spellings never share one code.
num='(0|[1-9][0-9]*)'
[[ $tag =~ ^v${num}\.${num}\.${num}(-alpha(\.${num})?)?$ ]] \
	|| fail "tag '$tag' is not vMAJOR.MINOR.PATCH, vMAJOR.MINOR.PATCH-alpha or vMAJOR.MINOR.PATCH-alpha.N"
major=${BASH_REMATCH[1]}
minor=${BASH_REMATCH[2]}
patch=${BASH_REMATCH[3]}
suffix=${BASH_REMATCH[4]}
n=${BASH_REMATCH[6]}

# Length checks first: arithmetic on a 30-digit number would overflow.
[ "${#major}" -le 2 ] && [ "$major" -le 20 ] || fail "tag '$tag': MAJOR $major is over 20, the versionCode limit"
[ "${#minor}" -le 2 ] || fail "tag '$tag': MINOR $minor is over 99"
[ "${#patch}" -le 3 ] || fail "tag '$tag': PATCH $patch is over 999"
if [ -z "$suffix" ]; then
	s=999
elif [ -z "$n" ]; then
	s=0
else
	[ "${#n}" -le 3 ] && [ "$n" -ge 1 ] && [ "$n" -le 899 ] \
		|| fail "tag '$tag': alpha number $n is not 1-899"
	s=$n
fi

code=$((major * 100000000 + minor * 1000000 + patch * 1000 + s))
[ "$code" -ge 1 ] || fail "tag '$tag' maps to versionCode 0; Play needs a positive versionCode"

echo "versionName=${tag#v}"
echo "versionCode=$code"
