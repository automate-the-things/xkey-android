#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tests scripts/licence-identifier.sh on a small repository in a temporary
# folder, then checks this repository with it. `make licence-identifier-test`.
set -euo pipefail

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
TMP=$(mktemp -d)
# shellcheck disable=SC2064  # expand TMP now
trap "rm -rf '${TMP}'" EXIT
runs=0 fails=0
REPO=${TMP}/repo
TAG=SPDX-License-Identifier:
LINE="${TAG} AGPL-3.0-only"

check() { # name condition...
	local name=$1
	shift
	runs=$((runs + 1))
	if ! "$@"; then
		fails=$((fails + 1))
		echo "FAIL ${name}: ${*:2}"
	fi
}
eq() { [ "$1" = "$2" ]; }
has() { [[ $1 == *"$2"* ]]; }
lacks() { [[ $1 != *"$2"* ]]; }

# run [--check]: the script of the small repository; sets RC and OUT.
run() {
	git -C "${REPO}" add -A
	RC=0
	OUT=$("${REPO}/scripts/licence-identifier.sh" "$@" 2>&1) || RC=$?
}

# put path line...: a file of the small repository.
put() {
	mkdir -p "$(dirname "${REPO}/$1")"
	printf '%s\n' "${@:2}" > "${REPO}/$1"
}

# fresh: a repository that holds the script and nothing else.
fresh() {
	rm -rf "${REPO:?}"
	mkdir -p "${REPO}/scripts"
	git -c init.defaultBranch=main init -q "${REPO}"
	cp "${SCRIPT_DIR}/licence-identifier.sh" "${REPO}/scripts/"
}

content() { cat "${REPO}/$1"; }
text() { printf '%s\n' "$@"; }

# A file with the identifier that is asked for passes; another one does not, and
# a run does not replace it.
fresh
put A.kt "// ${LINE}" 'package a'
run --check
check "right identifier passes" eq "${RC}" 0
for identifier in AGPL-3.0-or-later Apache-2.0 'AGPL-3.0-only OR MIT' AGPL-3.0 ''; do
	put src/B.kt "// ${TAG} ${identifier}" 'package b'
	run --check
	check "other_identifier_fails: '${identifier}'" eq "${RC}" 1
	check "other_identifier_fails: '${identifier}' is named" has "${OUT}" "src/B.kt: the identifier is ${identifier:-nothing}, not AGPL-3.0-only"
	check "other_identifier_fails: only that file" lacks "${OUT}" A.kt
	before=$(content src/B.kt)
	run
	check "other_identifier_fails: a run fails on '${identifier}'" eq "${RC}" 1
	check "other_identifier_fails: a run keeps '${identifier}'" eq "$(content src/B.kt)" "${before}"
done
put src/B.kt "// ${LINE}" "// ${TAG} MIT" 'package b'
run --check
check "other_identifier_fails: a second identifier" has "${OUT}" "src/B.kt: the identifier is MIT"

# A new file without the line fails in every language, and --check writes nothing.
fresh
for file in A.kt b/build.gradle.kts C.java c.c c.h init.gradle s.sh p.py w.yml w.yaml l.toml q.jq g.properties r.pro l.map \
	CMakeLists.txt Makefile Dockerfile r.xml "a name.kt"; do
	put "${file}" 'content'
	run --check
	check "missing_fails: ${file}" eq "${RC}" 1
	check "missing_fails: ${file} is named" has "${OUT}" "licence-identifier: ${file}: no ${TAG%:} line"
	check "missing_fails: ${file} is unchanged" eq "$(content "${file}")" content
	rm "${REPO:?}/${file}"
done
put tool '#!/bin/sh' 'true'
run --check
check "missing_fails: a script without an extension" has "${OUT}" "tool: no ${TAG%:} line"
put tool "the word ${LINE} is not at the start" 'true'
mv "${REPO:?}/tool" "${REPO:?}/tool.sh"
run --check
check "missing_fails: the identifier inside a sentence" has "${OUT}" "tool.sh: no ${TAG%:} line"
rm "${REPO:?}/tool.sh"
put A.kt "$(printf '//\n%.0s' {1..40})" "// ${LINE}"
run --check
check "missing_fails: the identifier far below the head" has "${OUT}" "A.kt: no ${TAG%:} line"

# What has no comments, or is no source file, is left alone.
fresh
put data.json '{}'
put README.md '# Title'
put NOTICE 'notice'
: > "${REPO}/empty.py"
run --check
check "other files: pass" eq "${RC}" 0

# Each place and comment form, and a second run that changes nothing.
fresh
put A.kt '/*' ' * 1. GNU Affero General Public License v3.0 (AGPL-3.0)' ' */' 'package a'
put B.kt '// Licensed under AGPL-3.0 (see LICENSE) or a commercial license.' 'package b'
put c.sh '#!/bin/sh' '# AGPL-3.0 or commercial.' 'true'
put d.xml '<?xml version="1.0" encoding="utf-8"?>' '<!-- Dual-licensed AGPL-3.0 / Commercial. -->' '<a/>'
put e.xml '<a/>'
put Dockerfile '# syntax=docker/dockerfile:1' 'FROM scratch'
put f.yml '# a comment' 'a: 1'
put h.yml '# ci-template: v1.90.0 - the workflow' 'a: 1'
put i.yml '# automerge v13.8: the workflow' 'a: 1'
printf 'a=1' > "${REPO}/g.properties"
chmod 755 "${REPO}/c.sh"
run
check "writes: passes" eq "${RC}" 0
check "writes: text below the line" eq "$(content A.kt)" \
	"$(text "// ${LINE}" '/*' ' * 1. GNU Affero General Public License, version 3 only (AGPL-3.0-only)' ' */' 'package a')"
check "writes: short text" eq "$(content B.kt)" \
	"$(text "// ${LINE}" '// Licensed under AGPL-3.0-only (version 3 only, see LICENSE) or a commercial license.' 'package b')"
check "writes: after a shebang" eq "$(content c.sh)" \
	"$(text '#!/bin/sh' "# ${LINE}" '# AGPL-3.0-only (version 3 only) or commercial.' 'true')"
check "writes: the mode stays" test -x "${REPO}/c.sh"
check "writes: after an XML declaration" eq "$(content d.xml)" \
	"$(text '<?xml version="1.0" encoding="utf-8"?>' "<!-- ${LINE} -->" '<!-- Dual-licensed AGPL-3.0-only (version 3 only) / Commercial. -->' '<a/>')"
check "writes: XML without a declaration" eq "$(content e.xml)" "$(text "<!-- ${LINE} -->" '<a/>')"
check "writes: after a parser directive" eq "$(content Dockerfile)" "$(text '# syntax=docker/dockerfile:1' "# ${LINE}" 'FROM scratch')"
check "writes: above a comment" eq "$(content f.yml)" "$(text "# ${LINE}" '# a comment' 'a: 1')"
check "writes: after a template's version" eq "$(content h.yml)" "$(text '# ci-template: v1.90.0 - the workflow' "# ${LINE}" 'a: 1')"
check "writes: after a version without a colon" eq "$(content i.yml)" "$(text '# automerge v13.8: the workflow' "# ${LINE}" 'a: 1')"
check "writes: adds no line feed at the end" eq "$(content g.properties; echo .)" "$(text "# ${LINE}" 'a=1.')"
git -C "${REPO}" add -A
run
check "second run: passes" eq "${RC}" 0
check "second run: changes nothing" git -C "${REPO}" diff --quiet
put A.kt "// ${LINE}" '// GNU Affero General Public License v3.0 (AGPL-3.0)' 'package a'
run --check
check "old text: fails" eq "${RC}" 1
check "old text: is named" has "${OUT}" "A.kt: the licence text does not say version 3 only"

# The folder in the script's list passes and stays; one with a like name does not.
fresh
put app/src/main/cpp/argon2/src/core.c 'int a;'
put app/src/main/cpp/argon2/src/ref.c "/* ${TAG} CC0-1.0 */"
put gradlew '#!/bin/sh'
run --check
check "listed_folder_passes" eq "${RC}" 0
run
check "listed_folder_passes: a run leaves it alone" eq "$(content app/src/main/cpp/argon2/src/core.c)" 'int a;'
put app/src/main/cpp/argon2_jni.c 'int b;'
run --check
check "listed_folder_passes: not its neighbour" has "${OUT}" "app/src/main/cpp/argon2_jni.c: no ${TAG%:} line"
check "listed_folder_passes: only its neighbour" lacks "${OUT}" argon2/

run --fix
check "unknown option" eq "${RC}" 2
rm -rf "${REPO:?}/.git"
RC=0
OUT=$(GIT_CEILING_DIRECTORIES=${TMP} "${REPO}/scripts/licence-identifier.sh" --check 2>&1) || RC=$?
check "no repository: fails" eq "${RC}" 1

# This repository.
RC=0
OUT=$("${SCRIPT_DIR}/licence-identifier.sh" --check 2>&1) || RC=$?
check "every_product_file" eq "${RC}" 0
[ "${RC}" -eq 0 ] || head -n 20 <<< "${OUT}"

[ "${fails}" -eq 0 ] || { echo "licence-identifier-test: ${fails} of ${runs} failed"; exit 1; }
echo "licence-identifier-test: all ${runs} passed"
