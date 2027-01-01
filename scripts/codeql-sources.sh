#!/usr/bin/env bash
# codeql-sources.sh <database> <native build folder>: fails when the C and C++
# database CodeQL made does not hold every C file of the app, or when the
# native build did not compile one of them for an ABI the app builds. A build
# that succeeds shows neither.
#
# The files are the .c files git lists under app/src/main/cpp, the ABIs those
# of abiFilters in app/build.gradle.kts. The database keeps the sources it
# extracted in src.zip, each under its absolute path. The native build leaves
# <abi>/compile_commands.json for each ABI; a file counts as compiled for an
# ABI when such a list names it and the object file it names is there.
# Needs git, jq and the JDK's jar. Tested by scripts/codeql-sources-test.sh.
set -euo pipefail

die() { echo "codeql-sources: $*" >&2; exit 1; }

[ $# -eq 2 ] && [ -n "$1" ] && [ -n "$2" ] || die "usage: codeql-sources.sh <database> <native build folder>"
database=$1
build=$2
command -v jar > /dev/null || die "jar is not on PATH (it ships with the JDK)"
[ -d "$database" ] || die "there is no CodeQL database at $database"
[ -f "$database/src.zip" ] || die "the CodeQL database $database has no src.zip, the archive of its sources"
[ -d "$build" ] || die "there is no native build folder at $build"

repo=$(CDPATH='' cd -P -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P && printf x)
repo=${repo%?x}

listed=$(git -C "$repo" -c core.quotePath=false ls-files -- ':(glob)app/src/main/cpp/**/*.c') || die "git ls-files failed in $repo"
[ -n "$listed" ] || die "git lists no C file under app/src/main/cpp"
mapfile -t files <<< "$listed"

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
  # One line for each compiled file whose object is there. An object's path
  # may be relative to the folder the compiler ran in.
  compiled=''
  for list in "${lists[@]}"; do
    entries=$(jq -r '.[] | [.file, (.output // ""), .directory] | .[]' "$list") || die "$list cannot be read"
    while IFS= read -r source && IFS= read -r object && IFS= read -r folder; do
      case $object in
        '') continue ;;
        /*) ;;
        *) object=$folder/$object ;;
      esac
      [ ! -s "$object" ] || compiled+=$source$'\n'
    done <<< "$entries"
  done
  for file in "${files[@]}"; do
    [[ $'\n'$compiled == *$'\n'"$repo/$file"$'\n'* ]] || miss "$file was not compiled for the ABI $abi"
  done
done

[ "$missing" -eq 0 ] || die "$missing missing, see above"
echo "codeql-sources: the CodeQL database holds all ${#files[@]} C files, each compiled for ${abis[*]}"
