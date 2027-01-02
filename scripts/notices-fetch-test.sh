#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tests scripts/notices.init.gradle with the project's Gradle, a small project and
# a repository on the loopback address (scripts/notices-stub-repo.java): an archive
# that was never published gives no line, one that could not be fetched gives the
# line scripts/notices.sh stops at. Needs bash, jq, a JDK and the Gradle
# distribution of the wrapper, and no other network. `make notices-fetch-test`.
set -euo pipefail

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
TMP=$(mktemp -d)
server=
cleanup() {
	[ -z "${server}" ] || kill "${server}" 2> /dev/null || :
	rm -rf "${TMP:?}"
}
trap cleanup EXIT INT TERM
runs=0 fails=0

# has name want pattern: whether files.tsv has a line that matches, yes or no.
has() {
	local got=no
	runs=$((runs + 1))
	if grep -qE "$3" "${TMP}/files.tsv"; then got=yes; fi
	[ "${got}" = "$2" ] || { fails=$((fails + 1)) && echo "FAIL $1: ${got}, want $2: $3" && cat "${TMP}/files.tsv"; }
}

java "${SCRIPT_DIR}/notices-stub-repo.java" "${TMP}/port" > "${TMP}/server.log" 2>&1 &
server=$!
for _ in $(seq 60); do
	[ ! -s "${TMP}/port" ] || break
	sleep 0.5
done
[ -s "${TMP}/port" ] || { echo "notices-fetch-test: the repository did not start"; cat "${TMP}/server.log"; exit 1; }

mkdir -p "${TMP}/project/app"
printf "rootProject.name = 'notices'\ninclude ':app'\n" > "${TMP}/project/settings.gradle"
cat > "${TMP}/project/app/build.gradle" << EOF
repositories { maven { url = 'http://127.0.0.1:$(cat "${TMP}/port")/'; allowInsecureProtocol = true } }
configurations { releaseRuntimeClasspath }
dependencies { releaseRuntimeClasspath 'com.example:fine:1.0', 'com.example:unpublished:1.0', 'com.example:broken:1.0' }
EOF
jq -n '{bomFormat: "CycloneDX", components: [("fine", "unpublished", "broken", "nopom") | {group: "com.example", name: .,
	version: "1.0", purl: "pkg:maven/com.example/\(.)@1.0", licenses: [{license: {id: "Apache-2.0"}}]}]}' > "${TMP}/sbom.json"

# GRADLEW as in the Makefile: a command with its options, from the repository's root.
cd "${SCRIPT_DIR}/.."
read -ra gradle <<< "${GRADLEW:-./gradlew}"
if ! NOTICES_SBOM=${TMP}/sbom.json NOTICES_OUT=${TMP}/files.tsv "${gradle[@]}" --project-dir "${TMP}/project" \
	--no-daemon --quiet --init-script "${SCRIPT_DIR}/notices.init.gradle" :app:noticesParts > "${TMP}/gradle.log" 2>&1 < /dev/null; then
	echo "notices-fetch-test: Gradle failed"
	tail -n 40 "${TMP}/gradle.log"
	exit 1
fi

has "a part that is all there" yes $'^library\tcom\\.example:fine:1\\.0\t'
has "its sources" yes $'^sources\tcom\\.example:fine:1\\.0\t'
has "its POM" yes $'^pom\tcom\\.example:fine:1\\.0\t'
has "never_published_sources_are_no_failure" no $'^(unfetched|sources)\tcom\\.example:unpublished:'
has "the rest of that part" yes $'^library\tcom\\.example:unpublished:1\\.0\t'
has "refused_sources_are_named" yes $'^unfetched\tcom\\.example:broken:1\\.0\tsources: '
has "a refused POM is named" yes $'^unfetched\tcom\\.example:nopom:1\\.0\tpom: '
has "no other part is named" no $'^unfetched\tcom\\.example:(fine|unpublished):'

# stops name part: notices.sh, given the lines of that part, stops with its name.
stops() {
	local out rc=0
	runs=$((runs + 1))
	grep -F "com.example:$2:1.0" "${TMP}/files.tsv" > "${TMP}/part.tsv"
	out=$("${SCRIPT_DIR}/notices.sh" "${TMP}/sbom.json" "${TMP}/part.tsv" "${TMP}/notices.md" 2>&1) || rc=$?
	if [ "${rc}" -eq 0 ] || [[ ${out} != *"com.example:$2:1.0: could not be fetched: "* ]]; then
		fails=$((fails + 1))
		echo "FAIL $1: exit ${rc}; output: ${out}"
	fi
}
stops "refused_sources_stop_the_notices" broken
stops "a refused POM stops the notices" nopom

# The parts that were fetched in full make the notices.
runs=$((runs + 1))
jq 'del(.components[2, 3])' "${TMP}/sbom.json" > "${TMP}/two.json"
grep -vE ':(broken|nopom):' "${TMP}/files.tsv" > "${TMP}/two.tsv"
if ! "${SCRIPT_DIR}/notices.sh" "${TMP}/two.json" "${TMP}/two.tsv" "${TMP}/notices.md" > "${TMP}/notices.log" 2>&1; then
	fails=$((fails + 1))
	echo "FAIL never_published_sources_do_not_stop_the_notices" && cat "${TMP}/notices.log"
fi

[ "${fails}" -eq 0 ] || { echo "notices-fetch-test: ${fails} of ${runs} failed"; exit 1; }
echo "notices-fetch-test: all ${runs} passed"
