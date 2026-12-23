#!/usr/bin/env bash
# Tests scripts/licence-check.sh with small SBOMs and allowlists, so it runs
# offline and without Gradle. `make licence-check-test`.
set -euo pipefail

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
TMP=$(mktemp -d)
# shellcheck disable=SC2064  # expand TMP now
trap "rm -rf '${TMP}'" EXIT INT TERM
runs=0 fails=0
SBOM=${TMP}/sbom.json LIST=${TMP}/allowlist

# expect name want-rc want-text: run the check on SBOM and LIST and compare its
# exit status and output.
expect() {
	local name=$1 want=$2 text=$3 rc=0 out
	runs=$((runs + 1))
	out=$("${SCRIPT_DIR}/licence-check.sh" "${SBOM}" "${LIST}" 2>&1) || rc=$?
	if [ "${rc}" -ne "${want}" ] || [[ "${out}" != *"${text}"* ]]; then
		fails=$((fails + 1))
		echo "FAIL ${name}: exit ${rc}, want ${want} and '${text}'; output: ${out}"
	fi
}

# sbom licenses: an SBOM of one MIT dependency and com.example:lib 1.0 with
# these licences.
sbom() {
	jq -n --argjson licenses "$1" '{bomFormat: "CycloneDX", components: [
		{group: "com.example", name: "first", version: "2.0", licenses: [{license: {id: "MIT"}}]},
		{group: "com.example", name: "lib", version: "1.0", licenses: $licenses}]}' > "${SBOM}"
}

# list line...: an allowlist of MIT, Apache-2.0 and these lines.
list() { printf '%s\n' '# comment' '' MIT Apache-2.0 "$@" > "${LIST}"; }

covered() { sbom "$2"; expect "$1" 0 "every dependency's licence is covered"; }
refused() { sbom "$2"; expect "$1" 1 "$3"; }

OTHER='[{"license": {"name": "Example Licence 1.0"}}]'

list
covered "listed id" '[{"license": {"id": "Apache-2.0"}}]'
refused "unlisted id" '[{"license": {"id": "GPL-3.0-only"}}]' "com.example:lib 1.0: GPL-3.0-only (not on the list)"
refused "unlisted name" "${OTHER}" "com.example:lib 1.0: Example Licence 1.0 (not on the list)"
refused "id differs in more than a prefix" '[{"license": {"id": "MIT-0"}}]' "MIT-0 (not on the list)"
refused "no licence" '[]' "(com.example:lib): no licence"

covered "several, all listed" '[{"license": {"id": "MIT"}}, {"license": {"id": "Apache-2.0"}}]'
refused "several, one unlisted" '[{"license": {"id": "MIT"}}, {"license": {"id": "GPL-3.0-only"}}]' "1.0: GPL-3.0-only (not"
covered "choice with one listed" '[{"expression": "GPL-3.0-only OR MIT"}]'
covered "choice in parentheses" '[{"expression": "(GPL-3.0-only OR MIT)"}]'
refused "choice with none listed" '[{"expression": "GPL-3.0-only OR LGPL-3.0-only"}]' "not on the list"
covered "all of an AND listed" '[{"expression": "Apache-2.0 AND MIT"}]'
refused "one of an AND unlisted" '[{"expression": "MIT AND GPL-3.0-only"}]' "not on the list"
covered "AND binds tighter, one side listed" '[{"expression": "MIT OR Apache-2.0 AND GPL-3.0-only"}]'
refused "AND binds tighter, no side listed" '[{"expression": "MIT AND GPL-3.0-only OR LGPL-3.0-only"}]' "not on the list"
refused "WITH is not the bare licence" '[{"expression": "Apache-2.0 WITH LLVM-exception"}]' "not on the list"
refused "nested parentheses" '[{"expression": "MIT OR (MIT AND Apache-2.0)"}]' "unknown expression"
refused "lower-case operator" '[{"expression": "MIT OR MIT and GPL-3.0-only"}]' "unknown expression"
refused "operand missing" '[{"expression": "MIT OR "}]' "unknown expression"
refused "operator as operand" '[{"expression": "MIT OR AND"}]' "unknown expression"
refused "licence and expression in one entry" '[{"license": {"id": "GPL-3.0-only"}, "expression": "MIT"}]' "unreadable licence"

list 'exception | com.example:lib | Example Licence 1.0 | app | approved 2026-01-31'
covered "exception" "${OTHER}"
refused "exception, other licence" '[{"license": {"name": "Example Licence 2.0"}}]' "Example Licence 2.0 (not on the list)"
sbom "${OTHER}"
jq '.components[1].name = "library"' "${SBOM}" > "${TMP}/other.json" && mv "${TMP}/other.json" "${SBOM}"
expect "exception, other dependency" 1 "com.example:library 1.0: Example Licence 1.0"
list 'build-only | com.example:lib | Example Licence 1.0 | unit tests | approved 2026-01-31'
refused "build-only, but shipped" "${OTHER}" "Example Licence 1.0 (build-only, but it ships)"

# Every uncovered dependency is named, a nested one too.
list
sbom '[{"license": {"id": "GPL-3.0-only"}}]'
jq '.components[1] as $lib | .components[0].components = [$lib | .name = "middle" | .licenses = [{license: {id: "MIT"}}]
	| .components = [$lib | .name = "deep"]]' "${SBOM}" > "${TMP}/nested.json" && mv "${TMP}/nested.json" "${SBOM}"
expect "nested dependency" 1 "com.example:deep 1.0: GPL-3.0-only"
expect "second dependency" 1 "com.example:lib 1.0: GPL-3.0-only"

# A list that cannot be read in full fails, whatever the SBOM holds.
sbom '[{"license": {"id": "MIT"}}]'
malformed() { list "$2"; expect "$1" 1 "line 5: not an entry"; }
malformed "two words" 'GPL 3'
malformed "operator as id" 'OR'
malformed "unknown kind" 'allowed | com.example:lib | X | app | reason'
malformed "missing field" 'exception | com.example:lib | X | app'
malformed "blank field" 'exception | com.example:lib | X | app |  '
malformed "extra field" 'exception | com.example:lib | X | app | reason | more'
malformed "no group" 'exception | lib | X | app | reason'
malformed "separator without spaces" 'exception|com.example:lib|X|app|reason'
printf '# only a comment\n\n' > "${LIST}"
expect "empty list" 1 "no entries"
rm "${LIST}"
expect "missing list" 1 "not a readable file"
list
echo '{"bomFormat": "CycloneDX",' > "${SBOM}"
expect "truncated SBOM" 1 "not valid JSON"
rm "${SBOM}"
expect "missing SBOM" 1 "no such file"

[ "${fails}" -eq 0 ] || { echo "licence-check-test: ${fails} of ${runs} failed"; exit 1; }
echo "licence-check-test: all ${runs} passed"
