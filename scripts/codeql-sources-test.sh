#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tests scripts/codeql-sources.sh against a made-up repository, CodeQL database and native build, and that codeql.yml runs it: no CodeQL, no SDK, no network. `make codeql-sources-test`.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d)
T=$(cd -P "${T}" && pwd)
trap 'rm -rf "${T:?}"' EXIT
FAILED=0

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
says() { grep -qF -- "$1" "${T}/out"; }

REPO="${T}/a repo"
CPP=app/src/main/cpp
ABIS='"arm64-v8a", "x86"'
# gradle <abiFilters statement>: the build script, with another name in a comment.
gradle() {
	printf 'cmake {\n  // abiFilters += listOf("mips")\n  %s\n}\n' "$1" > "${REPO:?}/app/build.gradle.kts"
}
mkdir -p "${REPO}/scripts" "${REPO}/${CPP}/lib/src"
cp "${ROOT}/scripts/codeql-sources.sh" "${REPO}/scripts/"
gradle "abiFilters += listOf(${ABIS})"
for name in jni.c lib/src/one.c lib/src/two.c; do echo "int x;" > "${REPO:?}/${CPP}/${name}"; done
echo "int x;" > "${REPO:?}/${CPP}/lib/src/one.h"
git -C "${REPO}" init -q
git -C "${REPO}" add .
# Not in git, so not a source of the app.
echo "int x;" > "${REPO:?}/${CPP}/scratch.c"

# database <file>...: a database whose archive holds these files of the
# repository, and a header from elsewhere.
database() {
	rm -rf "${T:?}/db" "${T:?}/src"
	mkdir -p "${T}/db" "${T}/src${REPO}"
	echo "int x;" > "${T:?}/src/system.h"
	local name
	for name in "$@"; do
		mkdir -p "$(dirname "${T}/src${REPO}/${CPP}/${name}")"
		cp "${REPO}/${CPP}/${name}" "${T:?}/src${REPO}/${CPP}/${name}"
	done
	jar --create --no-manifest --file "${T:?}/db/src.zip" -C "${T}/src" .
}
# native <abi> <file>...: what the native build leaves for an ABI that compiled
# these files; the first object's path is absolute, the others are relative.
native() {
	local folder="${T}/cxx/Debug/1a2b/$1" name object entries='[]'
	shift
	rm -rf "${folder:?}"
	mkdir -p "${folder}/obj"
	for name in "$@"; do
		object="obj/${name//\//_}.o"
		echo object > "${folder:?}/${object}"
		[ "${entries}" != '[]' ] || object="${folder}/${object}"
		entries=$(jq --arg d "${folder}" --arg f "${REPO}/${CPP}/${name}" --arg o "${object}" \
			'. + [{directory: $d, command: "clang", file: $f, output: $o}]' <<< "${entries}")
	done
	echo "${entries}" > "${folder:?}/compile_commands.json"
}
ALL=(jni.c lib/src/one.c lib/src/two.c)
full() {
	database "${ALL[@]}"
	rm -rf "${T:?}/cxx"
	native arm64-v8a "${ALL[@]}"
	native x86 "${ALL[@]}"
}
# run [database] [native build folder]: sets rc; the text goes to out.
run() {
	rc=0
	"${REPO}/scripts/codeql-sources.sh" "${1-${T}/db}" "${2-${T}/cxx}" > "${T:?}/out" 2>&1 < /dev/null || rc=$?
}

full
run
check "every file, every ABI: succeeds" eq "${rc}" 0
check "every file, every ABI: says what was checked" says "holds all 3 C and C++ files, each compiled for arm64-v8a x86"

database jni.c lib/src/one.c
run
check "a file the database lacks: fails" eq "${rc}" 1
check "a file the database lacks: names it" says "the CodeQL database does not hold ${CPP}/lib/src/two.c"
check "a file the database lacks: names no other file" not says "one.c"
database
run
check "a database without a source: names every file" eq "$(grep -c 'does not hold' "${T}/out")" 3

full
rm -rf "${T:?}/cxx/Debug/1a2b/x86"
run
check "an ABI that was not built: fails" eq "${rc}" 1
check "an ABI that was not built: names it" says "no compile_commands.json for the ABI x86 in"
check "an ABI that was not built: does not name the other" not says "arm64-v8a"

full
native x86 jni.c lib/src/two.c
run
check "a file one ABI leaves out: fails" eq "${rc}" 1
check "a file one ABI leaves out: names both" says "${CPP}/lib/src/one.c was not compiled for the ABI x86"
check "a file one ABI leaves out: names no other ABI" not says "arm64-v8a"

full
rm "${T:?}/cxx/Debug/1a2b/arm64-v8a/obj/lib_src_two.c.o"
run
check "a configured file without an object: fails" eq "${rc}" 1
check "a configured file without an object: names it" says "${CPP}/lib/src/two.c was not compiled for the ABI arm64-v8a"

# C++ files count like C files, under each of the three endings.
for ending in cc cpp cxx; do
	echo "int x;" > "${REPO:?}/${CPP}/lib/src/plus.${ending}"
	git -C "${REPO}" add "${CPP}/lib/src/plus.${ending}"
	full
	run
	check "a .${ending} file that is missing: fails" eq "${rc}" 1
	check "a .${ending} file the database lacks: is refused" says "the CodeQL database does not hold ${CPP}/lib/src/plus.${ending}"
	database "${ALL[@]}" "lib/src/plus.${ending}"
	native arm64-v8a "${ALL[@]}" "lib/src/plus.${ending}"
	run
	check "a .${ending} file one ABI leaves out: fails" eq "${rc}" 1
	check "a .${ending} file one ABI leaves out: is refused" says "${CPP}/lib/src/plus.${ending} was not compiled for the ABI x86"
	check "a .${ending} file one ABI leaves out: names no other ABI" not says "arm64-v8a"
	native x86 "${ALL[@]}" "lib/src/plus.${ending}"
	run
	check "a .${ending} file in the database and every ABI: succeeds" eq "${rc}" 0
	git -C "${REPO}" rm -q -f "${CPP}/lib/src/plus.${ending}"
done

# A line feed in a path stays inside its field.
odd=$'lib/src/odd\nname.c'
echo "int x;" > "${REPO:?}/${CPP}/${odd}"
full
native x86 "${odd}" "${ALL[@]}"
run
check "a compiled file with a line feed in its path: the files after it still count" eq "${rc}" 0
git -C "${REPO}" add "${CPP}/${odd}"
database "${ALL[@]}" "${odd}"
native arm64-v8a "${odd}" "${ALL[@]}"
run
check "a file of git with a line feed in its path: is found" eq "${rc}" 0
native x86 "${ALL[@]}"
run
check "a file of git with a line feed in its path: is refused when not compiled" eq "${rc}" 1
git -C "${REPO}" rm -q -f "${CPP}/${odd}"
full
native x86 jni.c lib/src/two.c
list="${T}/cxx/Debug/1a2b/x86/compile_commands.json"
entries=$(jq --arg f "${REPO}/${CPP}/lib/src/one.c"$'\n'"${T}/cxx/Debug/1a2b/x86/obj/jni.c.o" \
	'. + [{directory: "/", file: $f, output: "none.o"}]' "${list}")
echo "${entries}" > "${list:?}"
run
check "a path whose lines read as a source and its object: fails" eq "${rc}" 1
check "a path whose lines read as a source and its object: compiles nothing" says "${CPP}/lib/src/one.c was not compiled for the ABI x86"
echo '[{' > "${list:?}"
run
check "a compile_commands.json that is no JSON: fails" eq "${rc}" 1
check "a compile_commands.json that is no JSON: says so" says "${list} cannot be read"

# The list of files and ABIs follows the repository.
full
echo "int x;" > "${REPO:?}/${CPP}/new.c"
git -C "${REPO}" add "${CPP}/new.c"
run
check "a file added to git: is expected in the database" says "the CodeQL database does not hold ${CPP}/new.c"
check "a file added to git: is expected for each ABI" says "${CPP}/new.c was not compiled for the ABI x86"
git -C "${REPO}" rm -q -f "${CPP}/new.c"
gradle $'abiFilters += listOf(\n    "arm64-v8a",\n    "riscv64",\n    "x86",\n  )'
run
check "an ABI added to the build script: fails" eq "${rc}" 1
check "an ABI added to the build script: is expected" says "for the ABI riscv64"
gradle "abiFilters += listOf(${ABIS}, other)"
run
check "an ABI that is no quoted name: fails" eq "${rc}" 1
check "an ABI that is no quoted name: says so" says "holds something other than quoted names"
gradle "abiFilters.addAll(names)"
run
check "another way to set the ABIs: fails" eq "${rc}" 1
check "another way to set the ABIs: says so" says "an abiFilters is not written as"
gradle ""
run
check "no ABI in the build script: fails" eq "${rc}" 1
check "no ABI in the build script: says so" says "names no ABI"
gradle "abiFilters += listOf(${ABIS})"

# A jq before 1.7 refuses --raw-output0 and does everything else.
mkdir "${T}/old-jq"
cat > "${T:?}/old-jq/jq" << EOF
#!/usr/bin/env bash
for arg in "\$@"; do
	[ "\${arg}" != --raw-output0 ] || { echo "jq: Unknown arguments" >&2; exit 2; }
done
exec "$(command -v jq)" "\$@"
EOF
chmod +x "${T}/old-jq/jq"
PATH="${T}/old-jq:${PATH}" run
check "a jq without --raw-output0: fails" eq "${rc}" 1
check "a jq without --raw-output0: names the version it needs" says "jq 1.7 or later is needed"
check "a jq without --raw-output0: does not blame the build's list" not says "cannot be read"
run
check "the jq on PATH again: succeeds" eq "${rc}" 0

run "${T}/none"
check "no database folder: fails" eq "${rc}" 1
check "no database folder: says so" says "there is no CodeQL database at ${T}/none"
run "${T}/db" "${T}/none"
check "no native build folder: fails" eq "${rc}" 1
check "no native build folder: says so" says "there is no native build folder at ${T}/none"
run ''
check "an empty database path: fails" eq "${rc}" 1
check "an empty database path: prints the usage" says "usage:"
rm "${T:?}/db/src.zip"
run
check "a database without its archive: fails" eq "${rc}" 1
check "a database without its archive: says so" says "has no src.zip"

# The workflow runs the script after Analyze, for the C job, with its database.
workflow=$(< "${ROOT}/.github/workflows/codeql.yml")
after=${workflow#*uses: github/codeql-action/analyze@}
after=${after%%failure-issue:*}
step=${after#*- name:}
check "codeql.yml: a step after Analyze runs the script" \
	eq "$([[ ${step} == *"scripts/codeql-sources.sh \"\$DATABASE\" app/build/cxx"* ]] && echo yes)" yes
check "codeql.yml: the step runs for c-cpp" \
	eq "$([[ ${step} == *"if: matrix.language == 'c-cpp'"* ]] && echo yes)" yes
check "codeql.yml: the step takes the database from Analyze" \
	eq "$([[ ${step} == *'fromJSON(steps.analyze.outputs.db-locations '*').cpp'* ]] && echo yes)" yes
check "codeql.yml: the step's env can be evaluated when Analyze left no output" \
	eq "$([[ ${step} == *"fromJSON(steps.analyze.outputs.db-locations || '{}').cpp"* ]] && echo yes)" yes

[ "${FAILED}" = 0 ] || exit 1
echo "codeql-sources-test: ok"
