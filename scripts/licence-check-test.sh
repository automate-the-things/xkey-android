#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tests scripts/licence-check.sh, and scripts/notices.sh whose file it reads, with
# small SBOMs and allowlists, so it runs offline and without Gradle (needs bash,
# jq and the JDK's jar). It runs copies of the scripts beside a copy of
# scripts/licence-texts, whose lists it adds made-up texts to.
# `make licence-check-test`.
set -euo pipefail

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
TMP=$(mktemp -d)
# shellcheck disable=SC2064  # expand TMP now
trap "rm -rf '${TMP}'" EXIT INT TERM
runs=0 fails=0
SBOM=${TMP}/sbom.json LIST=${TMP}/allowlist NOTICES=${TMP}/notices.md
COPY=${TMP}/scripts
mkdir "${COPY:?}"
cp -R "${SCRIPT_DIR}"/{licence-check.sh,notices.sh,sbom-check.sh,licences.jq,licence-texts} "${COPY:?}/"

# expect name want-rc want-text: run the check on SBOM and LIST, with notices
# that hold every part of SBOM, and compare its exit status and output.
expect() {
	notices
	expect_notices "$@"
}

# known id file: lists the text of a file under an id, as if it had been read.
known() { printf '%s\t%s\ttest\n' "$1" "$(sha256sum < "$2" | cut -d ' ' -f 1)" >> "${COPY:?}/licence-texts/known.tsv"; }

# notices: an entry for every component of SBOM and a made-up text for each of
# its licences. An SBOM that cannot be read gets none; the check refuses it
# before it reads the notices.
declare -A made=()
notices() {
	local ids=() id number=0
	mapfile -t ids < <(jq -r -L "${COPY}" 'include "licences"; [.components | recurse(.[].components | arrays) | .[]
		| .licenses[] | (licence_names // [.expression])[] | text_id] | unique[]' "${SBOM}" 2> /dev/null)
	jq -r -L "${COPY}" 'include "licences"; $ARGS.positional as $ids | .components | recurse(.[].components | arrays) | .[]
		| "## \(.group):\(.name) \(.version)", "", (.licenses[] | (licence_names // [.expression])[] | . as $name
			| "- Licence: \($name), text \(($ids | index([$name | text_id])) + 1)"), ""' \
		"${SBOM}" --args "${ids[@]}" > "${NOTICES}" 2> /dev/null || : > "${NOTICES}"
	printf '# Licence texts\n' >> "${NOTICES}"
	for id in "${ids[@]}"; do
		number=$((number + 1))
		printf '## The terms of %s\nTo the last line of %s.\n' "${id}" "${id}" > "${TMP}/text"
		[ -n "${made["id ${id}"]:-}" ] || known "${id}" "${TMP}/text"
		made["id ${id}"]=1
		{ printf '\n## Text %s: %s\n\n~~~~text\n' "${number}" "${id}" && cat "${TMP}/text" && echo '~~~~'; } >> "${NOTICES}"
	done
}

# expect_notices name want-rc want-text: the same with NOTICES as it is.
expect_notices() {
	local name=$1 want=$2 text=$3 rc=0 out
	runs=$((runs + 1))
	out=$("${COPY}/licence-check.sh" "${SBOM}" "${LIST}" "${NOTICES}" 2>&1) || rc=$?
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

# The notices name every part with the text of its licence.
sbom '[{"license": {"id": "Apache-2.0"}}]'
notices
sed -i 's/^## com\.example:lib 1\.0$/## com.example:lib 0.9/' "${NOTICES}"
expect_notices "part_without_a_notice_fails" 1 "com.example:lib 1.0: no entry in the notices"
notices
sed -i '/^- Licence: Apache-2\.0/d' "${NOTICES}"
expect_notices "notice_without_its_text_fails, no licence named" 1 "com.example:lib 1.0: no text of Apache-2.0 in the notices"
notices
sed -i 's/^\(- Licence: Apache-2\.0, text\) 1$/\1 9/' "${NOTICES}"
expect_notices "notice_without_its_text_fails, no such text" 1 "com.example:lib 1.0: no text of Apache-2.0 in the notices"
notices
sed -i -e '/^## The terms of MIT$/d' -e '/^To the last line of MIT\.$/d' "${NOTICES}"
expect_notices "notice_without_its_text_fails, empty text" 1 "com.example:first 2.0: no text of MIT in the notices"
rm "${NOTICES}"
expect_notices "missing notices" 1 "not a readable file"

# A text stands for its licence only when it is that licence, whole.
notices
sed -i 's/^\(- Licence: Apache-2\.0, text\) 1$/\1 2/' "${NOTICES}"
expect_notices "text_of_another_licence_fails, by its number" 1 "com.example:lib 1.0: text 2 is one of MIT, not of Apache-2.0"
notices
sed -i -e 's/^## The terms of Apache-2\.0$/## The terms of MIT/' -e 's/^To the last line of Apache-2\.0\.$/To the last line of MIT./' "${NOTICES}"
expect_notices "text_of_another_licence_fails, by its words" 1 "text 1 is not a whole text of Apache-2.0"
notices
sed -i 's/^## Text 1: Apache-2\.0$/## Text 1: MIT/' "${NOTICES}"
expect_notices "text_of_another_licence_fails, by its heading" 1 "text 1 is not a whole text of MIT"
notices
sed -i '/^To the last line of Apache-2\.0\.$/d' "${NOTICES}"
expect_notices "text_cut_short_fails" 1 "text 1 is not a whole text of Apache-2.0"

# The app's unit test LicencesActivityTest refuses the same file.
UNCLOSED=${SCRIPT_DIR}/../app/src/test/resources/licences/unclosed-text.md
jq 'del(.components[0]) | .components[0].licenses[0].license.id = "MIT"' "${SBOM}" > "${TMP}/one.json" && mv "${TMP}/one.json" "${SBOM}"
sed '1,/^~~~~text$/d' "${UNCLOSED}" > "${TMP}/text"
known MIT "${TMP}/text"
cp "${UNCLOSED}" "${NOTICES}"
expect_notices "last_text_without_its_closing_line_fails" 1 "its last text has no closing line"
echo '~~~~' >> "${NOTICES}"
expect_notices "the same with its closing line" 0 "every dependency's licence is covered"

# notices.sh: a part that packs a licence, a NOTICE file and a source header, and
# one that packs nothing. A heading in the NOTICE file is text, not an entry.
mkdir -p "${TMP}/lib/META-INF" "${TMP}/first"
printf '## com.example:other 1.0\nThis product holds work of Example.\n' > "${TMP}/lib/META-INF/NOTICE"
printf 'Apache License\nVersion 2.0, January 2004\nThe terms of lib.\n' > "${TMP}/lib/META-INF/LICENSE"
printf '/*\n * Copyright 2020 Example Authors\n */\nclass A {}\n' > "${TMP}/lib/A.java"
echo 'class B {}' > "${TMP}/first/B.java"
jar cf "${TMP}/lib.jar" -C "${TMP}/lib" .
jar cf "${TMP}/first.jar" -C "${TMP}/first" .
known Apache-2.0 "${TMP}/lib/META-INF/LICENSE"
printf 'library\tcom.example:%s\t%s\n' lib:1.0 "${TMP}/lib.jar" first:2.0 "${TMP}/first.jar" > "${TMP}/files.tsv"
# written name want-rc want-text: run notices.sh on SBOM and compare.
written() {
	local rc=0 out
	runs=$((runs + 1))
	out=$("${COPY}/notices.sh" "${SBOM}" "${TMP}/files.tsv" "${NOTICES}" 2>&1 && cat "${NOTICES}") || rc=$?
	if [ "${rc}" -ne "$2" ] || [[ "${out}" != *"$3"* ]]; then
		fails=$((fails + 1))
		echo "FAIL $1: exit ${rc}, want $2 and '$3'; output: ${out}"
	fi
}
# same name want got: two words that have to be equal.
same() {
	runs=$((runs + 1))
	[ "$2" = "$3" ] || { fails=$((fails + 1)) && echo "FAIL $1: $3, want $2"; }
}
sbom '[{"license": {"id": "Apache-2.0"}}]'
written "a licence without a text" 1 "com.example:first 2.0: packs no text of its licence MIT"
jq '.components[0].licenses[0].license.id = "Apache-2.0"' "${SBOM}" > "${TMP}/apache.json" && mv "${TMP}/apache.json" "${SBOM}"
written "notice_file_of_a_part_is_kept" 0 '- Notice file: META-INF/NOTICE

~~~~text
## com.example:other 1.0
This product holds work of Example.
~~~~'
expect_notices "notices.sh writes what the check reads" 0 "every dependency's licence is covered"
written "the text a part packs" 0 'The terms of lib.'
written "copyright line of a source header" 0 '- Copyright 2020 Example Authors
'
written "no copyright line" 0 '- The files published for this part hold no copyright line.'
sed -i -e '/^## com\.example:other 1\.0$/d' -e '/^This product holds/d' "${NOTICES}"
expect_notices "notice_file_of_a_part_is_kept, text taken out" 1 "com.example:lib 1.0: no text of its file META-INF/NOTICE in the notices"

# The name of a licence comes from the POM of a library. Only the fixed list turns
# it into the name of a file; this one leads to a text that is there.
mv "${SBOM}" "${TMP}/good.json"
jq '.components[0].licenses = [{license: {name: "../licence-texts/Apache-2.0"}}]' "${TMP}/good.json" > "${SBOM}"
written "unknown_licence_name_stops_with_the_part" 1 "com.example:first 2.0: unknown licence ../licence-texts/Apache-2.0"
mv "${TMP}/files.tsv" "${TMP}/good.tsv"
: > "${TMP}/files.tsv"
written "unknown_licence_name_stops_before_any_file_is_read" 1 "com.example:first 2.0: unknown licence"
cp "${TMP}/good.tsv" "${TMP}/files.tsv"
jq '.components[1].licenses[0].license.id = "MIT"' "${TMP}/good.json" > "${SBOM}"
written "a packed text of another licence" 1 "com.example:lib 1.0: known.tsv lists its file META-INF/LICENSE under none of its licences"
cp "${TMP}/good.json" "${SBOM}"

# A text of its own, whole in the notices and then cut short.
written "the text for a part that packs none" 0 'Version 2.0, January 2004'
sed -i '/^   limitations under the License\.$/d' "${NOTICES}"
expect_notices "a real text cut short" 1 "is not a whole text of Apache-2.0"

# One reading of SPDX expressions: notices.sh writes a text for each operand, and
# the check asks for it.
known MIT <(echo 'The terms of MIT in lib.')
echo 'The terms of MIT in lib.' > "${TMP}/lib/META-INF/LICENSE-MIT"
jar cf "${TMP}/lib.jar" -C "${TMP}/lib" .
for expression in 'Apache-2.0 AND MIT' 'MIT OR Apache-2.0' '(MIT AND (Apache-2.0))' 'Apache-2.0 AND (MIT OR MIT)'; do
	jq --arg expression "${expression}" '.components[1].licenses = [{$expression}]' "${TMP}/good.json" > "${SBOM}"
	written "expression in notices.sh: ${expression}" 0 "- Licence expression: ${expression}
- Licence: Apache-2.0, text "
	expect_notices "expression_in_both_scripts: ${expression}" 0 "every dependency's licence is covered"
	sed -i '/^- Licence: MIT, text /d' "${NOTICES}"
	expect_notices "expression without one of its texts: ${expression}" 1 "com.example:lib 1.0: no text of MIT in the notices"
done
for expression in '(Apache-2.0 AND MIT' 'Apache-2.0 MIT' 'Apache-2.0 and MIT'; do
	jq --arg expression "${expression}" '.components[1].licenses = [{$expression}]' "${TMP}/good.json" > "${SBOM}"
	written "malformed expression in notices.sh: ${expression}" 1 "com.example:lib 1.0: its licence expression ${expression} cannot be read"
done
jq '.components[1].licenses = [{expression: "MIT AND (Apache-2.0 WITH Example-exception)"}]' "${TMP}/good.json" > "${SBOM}"
written "WITH is a licence of its own in notices.sh" 1 "com.example:lib 1.0: unknown licence Apache-2.0 WITH Example-exception"
cp "${TMP}/good.json" "${SBOM}"
rm "${TMP}/lib/META-INF/LICENSE-MIT"
jar cf "${TMP}/lib.jar" -C "${TMP}/lib" .

# The sources archive has the same NOTICE, one of its own, and a third under a
# name the library has too.
mkdir -p "${TMP}/lib-sources/META-INF"
cp "${TMP}/lib/META-INF/NOTICE" "${TMP}/lib-sources/NOTICE"
echo 'A notice in the sources alone.' > "${TMP}/lib-sources/NOTICE.txt"
echo 'The same name, other words.' > "${TMP}/lib-sources/META-INF/NOTICE"
jar cf "${TMP}/lib-sources.jar" -C "${TMP}/lib-sources" .
printf 'sources\tcom.example:lib:1.0\t%s\n' "${TMP}/lib-sources.jar" >> "${TMP}/files.tsv"
written "notices_of_library_and_sources_are_both_kept" 0 '- Notice file: META-INF/NOTICE (sources)

~~~~text
The same name, other words.
~~~~
- Notice file: NOTICE.txt

~~~~text
A notice in the sources alone.
~~~~'
same "equal_notices_are_kept_once" 1 "$(grep -c '^This product holds work of Example\.$' "${NOTICES}")"
expect_notices "notices of library and sources" 0 "every dependency's licence is covered"

# Nothing tells of an archive that was never published: first has no sources here
# and passes above. One that could not be fetched stops the script.
printf 'unfetched\tcom.example:first:2.0\tsources\n' >> "${TMP}/files.tsv"
written "unfetched_archive_stops_with_the_part" 1 "com.example:first:2.0: could not be fetched: sources"
cp "${TMP}/good.tsv" "${TMP}/files.tsv"

# What a part holds of others and does not tell of.
echo 'The notice of Example Work.' > "${COPY:?}/licence-texts/embedded/work.txt"
echo 'The terms of MIT for Example Work.' > "${COPY:?}/licence-texts/MIT.txt"
known MIT "${COPY}/licence-texts/MIT.txt"
cp "${COPY}/licence-texts/embedded.tsv" "${TMP}/embedded.tsv"
echo 'The notice of Other Work.' > "${COPY:?}/licence-texts/embedded/other.txt"
printf 'com.example:first\t2.0\t%s\tMIT\thttps://example.com/%s\t%s\n' 'Example Work' work work.txt 'Other Work' other other.txt \
	>> "${COPY:?}/licence-texts/embedded.tsv"
written "embedded_work_is_in_the_entry" 0 '- Contains: Example Work, https://example.com/work
- Contains: Other Work, https://example.com/other
'
written "embedded work, its notice" 0 '- Notice file: Example Work

~~~~text
The notice of Example Work.
~~~~'
written "embedded work, its licence" 0 'The terms of MIT for Example Work.'
written "embedded work, the notice of a second one" 0 '- Notice file: Other Work

~~~~text
The notice of Other Work.
~~~~'
expect_notices "embedded work, all there" 0 "every dependency's licence is covered"
cp "${NOTICES}" "${TMP}/whole.md"
# A line without the notice of its work fails, also where the notices lack it too:
# the word missing, a file that does not exist, no file at all.
cp "${COPY}/licence-texts/embedded.tsv" "${TMP}/works.tsv"
sed '/^- Notice file: Other Work$/,/^~~~~$/d' "${TMP}/whole.md" > "${NOTICES}"
for notice in missing absent.txt ''; do
	sed "s/other\.txt\$/${notice}/" "${TMP}/works.tsv" > "${COPY:?}/licence-texts/embedded.tsv"
	expect_notices "embedded_work_without_its_notice_fails: '${notice}'" 1 "com.example:first 2.0: the notice of Other Work is missing in embedded.tsv; its source is https://example.com/other"
	written "embedded_work_without_its_notice_stops: '${notice}'" 1 "com.example:first 2.0: the notice of Other Work is missing; its source is https://example.com/other"
done
cp "${TMP}/works.tsv" "${COPY:?}/licence-texts/embedded.tsv"
# without name pattern want-text: the check on the notices without these lines.
without() {
	sed "/$2/d" "${TMP}/whole.md" > "${NOTICES}"
	expect_notices "$1" 1 "$3"
}
without "embedded work, no line" '^- Contains: Example Work' "com.example:first 2.0: no line in the notices that it contains Example Work"
without "embedded work, no notice" '^The notice of Example Work\.$' "com.example:first 2.0: the notice of Example Work is not that of embedded/work.txt"
without "embedded work, no licence" '^- Licence: MIT' "com.example:first 2.0: no text of MIT in the notices"
jq '.components[0].version = "2.1"' "${TMP}/good.json" > "${SBOM}"
sed 's/first:2\.0/first:2.1/' "${TMP}/good.tsv" > "${TMP}/files.tsv"
written "embedded_work_of_another_version_stops" 1 "com.example:first 2.1: embedded.tsv tells of Example Work inside version 2.0"
sed 's/^\(## com\.example:first\) 2\.0$/\1 2.1/' "${TMP}/whole.md" > "${NOTICES}"
expect_notices "embedded work of another version in the check" 1 "com.example:first 2.1: embedded.tsv tells of Example Work inside version 2.0"
cp "${TMP}/embedded.tsv" "${COPY:?}/licence-texts/embedded.tsv"
cp "${TMP}/good.json" "${SBOM}"

sed '/first:2\.0/d' "${TMP}/good.tsv" > "${TMP}/files.tsv"
written "a part without files" 1 "com.example:first 2.0: no file of it"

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
