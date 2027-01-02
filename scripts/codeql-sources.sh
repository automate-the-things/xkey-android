#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# codeql-sources.sh <database> <native build folder>: fails when the C and C++
# database CodeQL made does not hold every C and C++ file of the app, or when
# the native build did not compile one of them for an ABI the app builds. A
# build that succeeds shows neither.
#
# The files are the C files (.c) and the C++ files (.cc, .cpp, .cxx) git lists
# under app/src/main/cpp; headers are not looked at. The ABIs are those of
# abiFilters in app/build.gradle.kts. The database keeps the sources it
# extracted in src.zip, each under its absolute path. The native build leaves
# <abi>/compile_commands.json for each ABI; a file counts as compiled for an
# ABI when such a list names it and the object file it names is there.
# Needs git, jq 1.7 and the JDK's jar. Tested by scripts/codeql-sources-test.sh.
set -euo pipefail

die() { echo "codeql-sources: $*" >&2; exit 1; }

[ $# -eq 2 ] && [ -n "$1" ] && [ -n "$2" ] || die "usage: codeql-sources.sh <database> <native build folder>"
database=$1
build=$2
command -v jar > /dev/null || die "jar is not on PATH (it ships with the JDK)"
jq -n --raw-output0 empty > /dev/null 2>&1 || die "jq 1.7 or later is needed: the jq on PATH is missing or does not know --raw-output0"
[ -d "$database" ] || die "there is no CodeQL database at $database"
[ -f "$database/src.zip" ] || die "the CodeQL database $database has no src.zip, the archive of its sources"
[ -d "$build" ] || die "there is no native build folder at $build"

repo=$(CDPATH='' cd -P -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P && printf x)
repo=${repo%?x}

# A path may hold a line feed, so paths are read up to a NUL byte.
sources=':(glob)app/src/main/cpp/**/*'
mapfile -d '' -t files < <(git -C "$repo" ls-files -z -- "$sources.c" "$sources.cc" "$sources.cpp" "$sources.cxx")
wait "$!" || die "git ls-files failed in $repo"
[ "${#files[@]}" -gt 0 ] || die "git lists no C or C++ file under app/src/main/cpp"

# Every abiFilters in the build script, comments left out, must be a list of
# quoted names: one written in another way is an error, not an ABI less.
gradle=$(sed 's,//.*,,' "$repo/app/build.gradle.kts") || die "app/build.gradle.kts cannot be read"
abis=()
rest=$gradle
while [[ $rest == *abiFilters* ]]; do
  rest=${rest#*abiFilters}
  [[ $rest =~ ^[[:space:]]*\+=[[:space:]]*listOf\(([^\)]*)\) ]] \
    || die "app/build.gradle.kts: an abiFilters is not written as += listOf(\"...\")"
  names=${BASH_REMATCH[1]}
  while [[ $names =~ ^[[:space:],]*\"([A-Za-z0-9_-]+)\" ]]; do
    abis+=("${BASH_REMATCH[1]}")
    names=${names#*\"*\"}
  done
  [[ $names =~ ^[[:space:],]*$ ]] || die "app/build.gradle.kts: an abiFilters holds something other than quoted names"
done
[ "${#abis[@]}" -gt 0 ] || die "app/build.gradle.kts names no ABI in abiFilters"

missing=0
miss() { echo "codeql-sources: $*" >&2; missing=$((missing + 1)); }

extracted=$(jar tf "$database/src.zip") || die "$database/src.zip cannot be listed"
for file in "${files[@]}"; do
  [[ $'\n'$extracted$'\n' == *$'\n'"${repo#/}/$file"$'\n'* ]] || miss "the CodeQL database does not hold $file"
done

for abi in "${abis[@]}"; do
  lists=()
  while IFS= read -r -d '' list; do lists+=("$list"); done \
    < <(find "$build" -type f -path "*/$abi/compile_commands.json" -print0)
  if [ "${#lists[@]}" -eq 0 ]; then
    miss "the native build left no compile_commands.json for the ABI $abi in $build"
    continue
  fi
  # The compiled files whose object is there. An object's path may be relative
  # to the folder the compiler ran in.
  unset compiled
  declare -A compiled=()
  for list in "${lists[@]}"; do
    # Three fields for each entry, each ended by a NUL byte.
    mapfile -d '' -t fields < <(jq --raw-output0 '.[] | [.file, (.output // ""), .directory] | .[]' "$list")
    wait "$!" || die "$list cannot be read"
    for ((i = 0; i < ${#fields[@]}; i += 3)); do
      source=${fields[i]} object=${fields[i + 1]} folder=${fields[i + 2]}
      [ -n "$source" ] || continue
      case $object in
        '') continue ;;
        /*) ;;
        *) object=$folder/$object ;;
      esac
      [ ! -s "$object" ] || compiled["$source"]=yes
    done
  done
  for file in "${files[@]}"; do
    [ -n "${compiled["$repo/$file"]-}" ] || miss "$file was not compiled for the ABI $abi"
  done
done

[ "$missing" -eq 0 ] || die "$missing missing, see above"
echo "codeql-sources: the CodeQL database holds all ${#files[@]} C and C++ files, each compiled for ${abis[*]}"
