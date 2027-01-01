#!/usr/bin/env bash
# ci-codeql-bundle.sh <dir>: downloads the CodeQL bundle that
# scripts/tool-pins.sh pins for the Kotlin analysis into <dir>, and prints the
# archive's path, the only line on stdout.
#
# The archive is checked against its SHA-256 before its path is printed, so
# nothing in it is used unchecked. A failed download, another sum or a missing
# pin is an error that leaves no archive: there is no other version to fall
# back to.
# Tested by scripts/ci-codeql-bundle-test.sh.
set -euo pipefail

# Only the path goes to stdout (3); what every command here prints goes to stderr.
exec 3>&1 1>&2

die() { echo "ci-codeql-bundle: $*" >&2; exit 1; }

[ $# -eq 1 ] && [ -n "$1" ] || die "usage: ci-codeql-bundle.sh <dir>"
case $1 in /*) dir=$1 ;; *) dir=$PWD/$1 ;; esac
cd "$(dirname "${BASH_SOURCE[0]}")/.."
unset CODEQL_BUNDLE_TAG CODEQL_BUNDLE_ARCHIVE CODEQL_BUNDLE_SHA256
# shellcheck source=scripts/tool-pins.sh
. scripts/tool-pins.sh
[ -n "${CODEQL_BUNDLE_TAG:-}" ] || die "scripts/tool-pins.sh names no CODEQL_BUNDLE_TAG"
[ -n "${CODEQL_BUNDLE_ARCHIVE:-}" ] || die "scripts/tool-pins.sh names no CODEQL_BUNDLE_ARCHIVE"
[[ ${CODEQL_BUNDLE_SHA256:-} =~ ^[0-9a-f]{64}$ ]] \
  || die "CODEQL_BUNDLE_SHA256 in scripts/tool-pins.sh is '${CODEQL_BUNDLE_SHA256:-}', not a SHA-256"

url=https://github.com/dsp-testing/codeql-cli-nightlies/releases/download/$CODEQL_BUNDLE_TAG/$CODEQL_BUNDLE_ARCHIVE
file=$dir/$CODEQL_BUNDLE_ARCHIVE
mkdir -p "$dir"
rm -f "${file:?}"
if ! build/docker/devcontainer/fetch.sh "$url" "$file" "$CODEQL_BUNDLE_SHA256"; then
  got='no file'
  [ ! -f "$file" ] || got=$(sha256sum < "$file" | cut -d' ' -f1)
  rm -f "${file:?}"
  die "$url could not be downloaded, or is not the pinned archive: expected $CODEQL_BUNDLE_SHA256, got $got"
fi
echo "ci-codeql-bundle: $CODEQL_BUNDLE_TAG, $CODEQL_BUNDLE_ARCHIVE"
printf '%s\n' "$file" >&3
