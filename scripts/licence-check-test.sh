#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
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

# The SBOM's own component, as the release SBOM names it.
OWN='{"component": {"type": "application", "name": "xkey-android", "licenses": [{"license": {"id": "AGPL-3.0-only"}}]}}'

# sbom licenses: an SBOM of one MIT dependency and com.example:lib 1.0 with
# these licences.
sbom() {
	jq -n --argjson own "${OWN}" --argjson licenses "$1" '{bomFormat: "CycloneDX", metadata: $own, components: [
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
covered "nested parentheses" '[{"expression": "MIT OR (MIT AND Apache-2.0)"}]'
covered "group on the left" '[{"expression": "(MIT AND Apache-2.0) OR GPL-3.0-only"}]'
covered "doubled parentheses" '[{"expression": "((MIT))"}]'
covered "three levels" '[{"expression": "MIT AND (Apache-2.0 AND (GPL-3.0-only OR (MIT AND Apache-2.0)))"}]'
covered "no spaces around parentheses" '[{"expression": "(MIT)AND(Apache-2.0 OR(GPL-3.0-only))"}]'
covered "extra spaces" '[{"expression": " MIT  AND ( Apache-2.0 ) "}]'
covered "unlisted AND, then a listed choice" '[{"expression": "GPL-3.0-only AND LGPL-3.0-only OR MIT"}]'
covered "choice in a group of an AND" '[{"expression": "(GPL-3.0-only OR MIT) AND Apache-2.0"}]'
refused "AND with an unlisted group" '[{"expression": "MIT AND (GPL-3.0-only OR LGPL-3.0-only)"}]' "not on the list"
refused "a group is not split at its OR" '[{"expression": "(MIT OR Apache-2.0) AND GPL-3.0-only"}]' "not on the list"
refused "WITH in a group" '[{"expression": "(Apache-2.0 WITH LLVM-exception)"}]' "not on the list"

# A malformed part spoils the whole, even beside a listed choice.
for expression in '(MIT' 'MIT)' ')MIT(' '()' 'MIT OR ()' 'MIT Apache-2.0' '(MIT)(MIT)' 'MIT (OR MIT)' \
	'MIT OR (AND MIT)' '(MIT) WITH LLVM-exception' 'MIT WITH (LLVM-exception)' 'MIT WITH' 'WITH MIT' \
	'MIT OR MIT WITH LLVM-exception WITH LLVM-exception' 'MIT OR (GPL-3.0-only' 'MIT OR GPL_3' 'MIT OR -MIT' \
	$'MIT\nOR MIT' $'MIT\n'; do
	refused "malformed: ${expression}" "$(jq -n --arg expression "${expression}" '[{$expression}]')" "(unknown expression)"
done
refused "lower-case operator" '[{"expression": "MIT OR MIT and GPL-3.0-only"}]' "unknown expression"
refused "operand missing" '[{"expression": "MIT OR "}]' "unknown expression"
refused "operator as operand" '[{"expression": "MIT OR AND"}]' "unknown expression"
refused "licence and expression in one entry" '[{"license": {"id": "GPL-3.0-only"}, "expression": "MIT"}]' "unreadable licence"
refused "id and name in one licence" '[{"license": {"id": "MIT", "name": "GPL-3.0-only"}}]' "unreadable licence (both an id and a name)"

list 'exception | com.example:lib | Example Licence 1.0 | app | approved 2026-01-31'
covered "exception" "${OTHER}"
refused "exception, other licence" '[{"license": {"name": "Example Licence 2.0"}}]' "Example Licence 2.0 (not on the list)"
sbom "${OTHER}"
jq '.components[1].name = "library"' "${SBOM}" > "${TMP}/other.json" && mv "${TMP}/other.json" "${SBOM}"
expect "exception, other dependency" 1 "com.example:library 1.0: Example Licence 1.0"
list 'exception | com.example:lib | GPL-3.0-only | app | approved 2026-01-31'
covered "exception for one operand in a group" '[{"expression": "MIT AND (GPL-3.0-only OR LGPL-3.0-only)"}]'
refused "exception for another operand" '[{"expression": "MIT AND (LGPL-3.0-only AND GPL-3.0-only)"}]' "not on the list"
refused "exception, licence WITH an exception" '[{"expression": "MIT AND (GPL-3.0-only WITH GCC-exception-3.1)"}]' "not on the list"
list 'exception | com.example:lib | GPL-3.0-only WITH GCC-exception-3.1 | app | approved 2026-01-31'
covered "exception for a WITH in a group" '[{"expression": "MIT AND (GPL-3.0-only WITH GCC-exception-3.1)"}]'
list 'exception | com.example:lib | (GPL-3.0-only OR LGPL-3.0-only) | app | approved 2026-01-31'
covered "exception for the whole expression" '[{"expression": "(GPL-3.0-only OR LGPL-3.0-only)"}]'
list 'build-only | com.example:lib | Example Licence 1.0 | unit tests | approved 2026-01-31'
refused "build-only, but shipped" "${OTHER}" "Example Licence 1.0 (build-only, but it ships)"

# named who licence: an SBOM of the dependency group:name 1.0 under a licence
# that has a name and no SPDX id.
named() {
	jq -n --argjson own "${OWN}" --arg who "$1" --arg licence "$2" '($who | split(":")) as [$group, $name] | {bomFormat: "CycloneDX", metadata: $own,
		components: [{$group, $name, version: "1.0", licenses: [{license: {name: $licence}}]}]}' > "${SBOM}"
}

# Bouncy Castle's own name for the MIT licence, for its three libraries only.
BC='Bouncy Castle Licence'
for library in bcprov-jdk18on bcpkix-jdk18on bcutil-jdk18on; do
	list
	named "org.bouncycastle:${library}" "${BC}"
	expect "${library}" 0 "every dependency's licence is covered"
	printf '%s\n' Apache-2.0 > "${LIST}"
	expect "${library}, MIT not listed" 1 "org.bouncycastle:${library} 1.0: ${BC} (not on the list)"
done
list
named com.example:bcprov-jdk18on "${BC}"
expect "Bouncy Castle licence, other group" 1 "com.example:bcprov-jdk18on 1.0: ${BC} (not on the list)"
named org.bouncycastle:bcmail-jdk18on "${BC}"
expect "Bouncy Castle licence, other library" 1 "org.bouncycastle:bcmail-jdk18on 1.0: ${BC} (not on the list)"
named org.bouncycastle:bcprov-jdk18on "${BC} 2"
expect "Bouncy Castle library, other licence" 1 "org.bouncycastle:bcprov-jdk18on 1.0: ${BC} 2 (not on the list)"

# The project's own list: it covers the three, and an SBOM fails with the name of
# the one library it does not cover.
cp "${SCRIPT_DIR}/../docs/licence-allowlist" "${LIST}"
jq -n --argjson own "${OWN}" --arg licence "${BC}" '{bomFormat: "CycloneDX", metadata: $own, components: [("bcprov", "bcpkix", "bcutil")
	| {group: "org.bouncycastle", name: "\(.)-jdk18on", version: "1.0", licenses: [{license: {name: $licence}}]}]}' > "${SBOM}"
expect "project list, Bouncy Castle" 0 "every dependency's licence is covered"
jq '.components += [{group: "com.google.mlkit", name: "barcode-scanning", version: "17.3.0",
	licenses: [{license: {name: "ML Kit Terms of Service"}}]}]' "${SBOM}" > "${TMP}/added.json" && mv "${TMP}/added.json" "${SBOM}"
expect "project list, a library it does not cover" 1 \
	"licence-check: ${SBOM}: com.google.mlkit:barcode-scanning 17.3.0: ML Kit Terms of Service (not on the list)"

# The app's own licence: exactly AGPL-3.0-only, also when the list covers the other.
list
sbom '[{"license": {"id": "MIT"}}]'
expect "own_licence_in_the_sbom" 0 "every dependency's licence is covered"
for licenses in '[{"license": {"id": "AGPL-3.0-or-later"}}]' '[{"license": {"id": "MIT"}}]' '[]' 'null' \
	'[{"license": {"name": "AGPL-3.0-only"}}]' '[{"expression": "AGPL-3.0-only OR MIT"}]' \
	'[{"license": {"id": "AGPL-3.0-only"}}, {"license": {"id": "MIT"}}]'; do
	sbom '[{"license": {"id": "MIT"}}]'
	jq --argjson licenses "${licenses}" '.metadata.component.licenses = $licenses' "${SBOM}" > "${TMP}/own.json" && mv "${TMP}/own.json" "${SBOM}"
	expect "own_licence_in_the_sbom: ${licenses}" 1 "${SBOM}: the licence of its own component is "
done
for metadata in null '{}' '{"component": []}'; do
	jq --argjson metadata "${metadata}" '.metadata = $metadata' "${SBOM}" > "${TMP}/own.json" && mv "${TMP}/own.json" "${SBOM}"
	expect "own_licence_in_the_sbom: metadata ${metadata}" 1 "its own component"
done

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
