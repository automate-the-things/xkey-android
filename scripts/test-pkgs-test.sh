#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tests GO_TEST_PKGS on the unit-test targets with `make -n`. `make test-pkgs-test`.
#
# For test, coverage, test-shard, it-jvm-test and it-jvm-test-shard: unset
# and empty print exactly the commands of the Makefile at TEST_PKGS_BASE_REF
# (default HEAD, written to a temp file and run with make -f).
# test and it-jvm-test are narrowed: one package gives one --tests filter, two
# packages exactly those two, and either passes -PgoTestPkgs=true once (unset
# and empty never do); an invalid name fails before the target's own recipe
# prints a command. it-jvm-test hands the packages to the make inside the
# image, so for it the check is the GO_TEST_PKGS argument it passes.
# coverage, test-shard and it-jvm-test-shard feed the whole-suite coverage
# report, so they ignore GO_TEST_PKGS: one package, two packages and an invalid
# name all print exactly the commands printed with it unset. Nothing runs:
# make -n prints, and IT_IMAGE=sha256:0 skips the image build prerequisite.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
REF=${TEST_PKGS_BASE_REF:-HEAD}
T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
FAILED=0

cd "${ROOT}"
git show "${REF}:Makefile" > "${T}/Makefile.base"

check() {
	local what=$1
	shift
	if "$@"; then
		echo "ok   ${what}"
	else
		echo "FAIL ${what}"
		FAILED=1
	fi
}
eq() { [ "$1" = "$2" ]; }
not() { ! "$@"; }
# $1 make's exit status, $2 its output.
refused_with_usage() { [ "$1" != 0 ] && [[ $2 == *"usage: GO_TEST_PKGS="* ]]; }
no_command() { [[ $1 != *gradlew* && $1 != *"docker compose"* ]]; }

# make -n with a clean make environment: no GO_TEST_PKGS or command-line
# variables inherited from the caller (a parent make's MAKEFLAGS included).
mk() {
	env -u GO_TEST_PKGS -u MAKEFLAGS -u MFLAGS -u MAKELEVEL make --no-print-directory -n "$@" 2>&1
}

# The --tests filters in $1, one per line, in order.
filters() {
	local s=$1 re="--tests '([^']*)'"
	while [[ ${s} =~ ${re} ]]; do
		printf '%s\n' "${BASH_REMATCH[1]}"
		s=${s#*"${BASH_REMATCH[0]}"}
	done
}

# The GO_TEST_PKGS argument handed to the make inside the image, or nothing.
handed() {
	local re='GO_TEST_PKGS="([^"]*)"'
	if [[ $1 =~ ${re} ]]; then printf '%s\n' "${BASH_REMATCH[1]}"; fi
}

# How many times -PgoTestPkgs=true appears in $1 (the property that lets an
# empty filtered run pass; make adds it exactly when it adds filters).
props() {
	local s=$1 n=0 p='-PgoTestPkgs=true'
	while [[ ${s} == *"${p}"* ]]; do
		n=$((n + 1))
		s=${s#*"${p}"}
	done
	echo "${n}"
}

ONE=com.automatethethings.xkey.protocol
TWO=(com.automatethethings.xkey.protocol com.automatethethings.xkey.credential)
WANT_ONE="${ONE}.*"
WANT_TWO=$(printf '%s.*\n' "${TWO[@]}")

while read -r target rest; do
	read -r -a extra <<< "${rest}"
	set -- "${extra[@]}"
	base=$(mk -f "${T}/Makefile.base" "${target}" "$@") || true
	unset_out=$(mk "${target}" "$@") || true
	empty_out=$(mk "${target}" "$@" GO_TEST_PKGS=) || true
	check "${target}: unset prints the commands of ${REF}'s Makefile" eq "${unset_out}" "${base}"
	check "${target}: empty prints the commands of ${REF}'s Makefile" eq "${empty_out}" "${base}"
	check "${target}: unset has no --tests filter" eq "$(filters "${unset_out}")" ""
	one=$(mk "${target}" "$@" GO_TEST_PKGS="${ONE}") || true
	two=$(mk "${target}" "$@" GO_TEST_PKGS="${TWO[*]}") || true
	check "${target}: unset has no -PgoTestPkgs" eq "$(props "${unset_out}")" 0
	check "${target}: empty has no -PgoTestPkgs" eq "$(props "${empty_out}")" 0
	case ${target} in
	it-jvm-*)
		check "${target}: one package handed to the image's make" eq "$(handed "${one}")" "${ONE}"
		check "${target}: two packages handed to the image's make" eq "$(handed "${two}")" "${TWO[*]}"
		check "${target}: unset hands no packages" eq "$(handed "${unset_out}")" ""
		check "${target}: the image's make adds -PgoTestPkgs, not this one" eq "$(props "${one}")" 0
		;;
	*)
		check "${target}: one package gives exactly one --tests filter" eq "$(filters "${one}")" "${WANT_ONE}"
		check "${target}: two packages give exactly those two filters" eq "$(filters "${two}")" "${WANT_TWO}"
		check "${target}: one package passes -PgoTestPkgs=true once" eq "$(props "${one}")" 1
		check "${target}: two packages pass -PgoTestPkgs=true once" eq "$(props "${two}")" 1
		;;
	esac
	rc=0
	bad=$(mk "${target}" "$@" 'GO_TEST_PKGS=com.x;rm') || rc=$?
	check "${target}: 'com.x;rm' fails with a usage line" refused_with_usage "${rc}" "${bad}"
	check "${target}: 'com.x;rm' prints no command" no_command "${bad}"
done << 'EOF'
test
it-jvm-test IT_IMAGE=sha256:0
EOF

# The targets whose JaCoCo data makes the whole-suite coverage report: set,
# GO_TEST_PKGS changes nothing they print.
while read -r target rest; do
	read -r -a extra <<< "${rest}"
	set -- "${extra[@]}"
	base=$(mk -f "${T}/Makefile.base" "${target}" "$@") || true
	unset_out=$(mk "${target}" "$@") || true
	empty_out=$(mk "${target}" "$@" GO_TEST_PKGS=) || true
	one=$(mk "${target}" "$@" GO_TEST_PKGS="${ONE}") || true
	two=$(mk "${target}" "$@" GO_TEST_PKGS="${TWO[*]}") || true
	bad=$(mk "${target}" "$@" 'GO_TEST_PKGS=com.x;rm') || true
	check "${target}: unset prints the commands of ${REF}'s Makefile" eq "${unset_out}" "${base}"
	check "${target}: empty prints the commands of ${REF}'s Makefile" eq "${empty_out}" "${base}"
	check "${target}: one package prints the same as unset (not narrowed)" eq "${one}" "${unset_out}"
	check "${target}: two packages print the same as unset (not narrowed)" eq "${two}" "${unset_out}"
	check "${target}: 'com.x;rm' is ignored, the same as unset" eq "${bad}" "${unset_out}"
	check "${target}: one package has no --tests filter" eq "$(filters "${one}")" ""
	check "${target}: one package has no -PgoTestPkgs" eq "$(props "${one}")" 0
	check "${target}: one package hands no packages" eq "$(handed "${one}")" ""
done << 'EOF'
coverage
test-shard TEST_SHARD=1
it-jvm-test-shard IT_SHARD=1 IT_IMAGE=sha256:0
EOF

# More malformed names, on test alone (one validator serves every target).
for name in 1com com..x .com com. 'com.x*' "com.x'y" com-x; do
	rc=0
	mk test "GO_TEST_PKGS=com.ok ${name}" > /dev/null || rc=$?
	check "test: '${name}' refused" eq "$([ "${rc}" != 0 ] && echo refused)" refused
done
check "test: names with digits and underscores accepted" eq \
	"$(filters "$(mk test GO_TEST_PKGS='a_1.B2 _x')")" "$(printf '%s\n' 'a_1.B2.*' '_x.*')"

if [ "${FAILED}" != 0 ]; then
	echo "test-pkgs-test: FAILED"
	exit 1
fi
echo "test-pkgs-test: ok"
