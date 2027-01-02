#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Checks every component of a CycloneDX JSON SBOM, nested ones included, against
# a licence allowlist; docs/licence-allowlist describes the format at its top.
# The SBOM's own component, the app, must state AGPL-3.0-only and nothing else.
# Prints one line per dependency the list does not cover and exits 1. Whatever
# it cannot read (any file, a list line, a licence expression) fails too.
# Then does the same for every component the third-party notices do not name with
# the text of each of its licences; scripts/notices.sh writes them. A text counts
# when scripts/licence-texts/known.tsv lists its SHA-256 under that licence, so
# one of another licence, a changed one and one cut short fail. The notices also
# have to hold what scripts/licence-texts/embedded.tsv says is inside a part, and
# each line of that list has to name the work's own notice.
# Needs bash, jq and the coreutils, no network; `make licence-check` runs it.
#   scripts/licence-check.sh <sbom.json> <allowlist> <notices.md>
set -euo pipefail

[ $# -eq 3 ] || { echo "usage: $0 <sbom.json> <allowlist> <notices.md>" >&2; exit 2; }
SBOM=$1 ALLOWLIST=$2 NOTICES=$3
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
TEXTS=${SCRIPT_DIR}/licence-texts

# report file lines: one message per line, then fail.
report() {
	while IFS= read -r line; do echo "licence-check: $1: ${line}" >&2; done <<< "$2"
	exit 1
}

if [ ! -f "${ALLOWLIST}" ] || [ ! -r "${ALLOWLIST}" ]; then report "${ALLOWLIST}" "not a readable file"; fi

# The shape first: from here on every component is an object with a version and
# a licence, and every nested list is a list.
"${SCRIPT_DIR}/sbom-check.sh" "${SBOM}" > /dev/null || exit 1

# The app's own licence, metadata.component: that one identifier, and no other
# licence or expression beside it.
if ! own=$(jq -r '.metadata.component.licenses as $licences
	| if $licences == [{license: {id: "AGPL-3.0-only"}}] then ""
	  else "the licence of its own component is \($licences // "missing" | tojson), not AGPL-3.0-only" end' "${SBOM}"); then
	report "${SBOM}" "its own component cannot be read"
fi
[ -z "${own}" ] || report "${SBOM}" "${own}"

# The list as JSON: {bad: [message], ids: [id], entries: [{kind, who, licence}]}.
if ! list=$(jq -n --rawfile text "${ALLOWLIST}" '
	def entry:
		if test("\\|") then
			split(" | ") as $f
			| if ($f | length) == 5 and ($f[0] == "exception" or $f[0] == "build-only")
				and all($f[]; test("\\A[^\\s|]([^|]*[^\\s|])?\\z"))
				and ($f[1] | test("\\A[^\\s:]+:[^\\s:]+\\z"))
			  then {kind: $f[0], who: $f[1], licence: $f[2]} else null end
		elif test("\\A[A-Za-z0-9][A-Za-z0-9.+-]*\\z")
			and (IN("exception", "build-only", "AND", "OR", "WITH") | not) then {kind: "id", id: .}
		else null end;
	[$text | split("\n") | to_entries[] | select(.value | test("\\S") and (startswith("#") | not))
		| {line: (.key + 1), text: .value, entry: (.value | entry)}] as $lines
	| {bad: [$lines[] | select(.entry == null) | "line \(.line): not an entry: \(.text)"],
	   ids: [$lines[].entry | select(.kind? == "id") | .id],
	   entries: [$lines[].entry | select(.kind? == "exception" or .kind? == "build-only")]}
	| if .bad == [] and .ids == [] and .entries == [] then .bad = ["no entries"] else . end'); then
	report "${ALLOWLIST}" "cannot be read"
fi
bad=$(jq -r '.bad[]' <<< "${list}")
[ -z "${bad}" ] || report "${ALLOWLIST}" "${bad}"

# scripts/licences.jq reads the licence expressions, for notices.sh too.
if ! uncovered=$(jq -r -L "${SCRIPT_DIR}" --argjson list "${list}" '
	include "licences";
	def text: type == "string" and test("\\S");
	def listed($who; $kind): . as $licence
		| any($list.entries[]; .kind == $kind and .who == $who and .licence == $licence);
	def id_ok($who): . as $id | any($list.ids[]; . == $id) or listed($who; "exception");
	# Whether the list covers an expression; null when it is malformed.
	def covered($who): spdx(id_ok($who)) | if . == null then null else .covered end;
	# Bouncy Castle publishes the text of the MIT licence under a name of its own.
	# The three libraries are named, so no other dependency passes under that name.
	def is_mit($who): . == "Bouncy Castle Licence" and ($who | IN("org.bouncycastle:bcprov-jdk18on",
		"org.bouncycastle:bcpkix-jdk18on", "org.bouncycastle:bcutil-jdk18on"));
	# One entry of .licenses: {name, why}, why empty when the list covers it.
	def judge($who):
		if (.expression | text) and .license != null then {name: "unreadable licence", why: "both a licence and an expression"}
		elif .license | type == "object" and has("id") and has("name") then {name: "unreadable licence", why: "both an id and a name"}
		elif .expression | text then .expression
			| {name: ., why: (if listed($who; "exception") then ""
				else covered($who) | if . == null then "unknown expression" elif . then "" else "not on the list" end end)}
		elif .license.id | text then .license.id | {name: ., why: (if id_ok($who) then "" else "not on the list" end)}
		else .license.name | {name: ., why: (if listed($who; "exception") or (is_mit($who) and ("MIT" | id_ok($who))) then ""
			else "not on the list" end)} end
		| if .why != "" and (.name | listed($who; "build-only")) then .why = "build-only, but it ships" else . end;
	.components | recurse(.[].components | arrays) | .[]
	| "\(.group // ""):\(.name // "")" as $who
	| "\($who) \(.version)" as $dependency
	| [.licenses[] | judge($who) | select(.why != "") | "\(.name) (\(.why))"]
	| select(length > 0) | "\($dependency): \(join("; "))"' "${SBOM}"); then
	report "${SBOM}" "cannot be read"
fi
[ -z "${uncovered}" ] || report "${SBOM}" "${uncovered}"

# The notices: an entry is "## group:name version" with "- Licence: name, text N"
# lines, text N is under "## Text N: id", and "- Notice file: path" has the text
# of that file right after it. A text stands between two lines of ~~~~, and the
# app refuses a file that ends inside one. As JSON: {open, entries: {part:
# {licences: {name: number}, contains: [line], files: {name: text}}}, texts:
# {number: {id, text}}}.
if [ ! -f "${NOTICES}" ] || [ ! -r "${NOTICES}" ]; then report "${NOTICES}" "not a readable file"; fi
if ! read=$(jq -n --rawfile notices "${NOTICES}" '
	reduce ($notices | split("\n"))[] as $line ({at: "", open: false, number: "", file: "", entries: {}, texts: {}};
		if .open then
			if $line == "~~~~" then .open = false | .file = ""
			elif .number != "" then .texts[.number].text += $line + "\n"
			elif .file != "" then .entries[.at].files[.file] += $line + "\n"
			else . end
		elif $line == "~~~~text" then .open = true
		elif $line | startswith("## Text ") then
			($line | ltrimstr("## Text ") | split(": ")) as $f
			| .at = "" | .file = "" | .number = $f[0] | .texts[.number].id = ($f[1:] | join(": "))
		elif $line | startswith("## ") then
			.at = ($line | ltrimstr("## ")) | .number = "" | .file = "" | .entries[.at] = {licences: {}, contains: [], files: {}}
		elif .at == "" then .
		elif $line | startswith("- Licence: ") then
			($line | ltrimstr("- Licence: ") | split(", text ")) as $f | .entries[.at].licences[$f[:-1] | join(", text ")] = $f[-1]
		elif $line | startswith("- Contains: ") then .entries[.at].contains += [$line | ltrimstr("- Contains: ")]
		elif $line | startswith("- Notice file: ") then
			.file = ($line | ltrimstr("- Notice file: ")) | .entries[.at].files[.file] = ""
		else . end)'); then
	report "${NOTICES}" "cannot be read"
fi
[ "$(jq .open <<< "${read}")" = false ] || report "${NOTICES}" "its last text has no closing line"

# The numbers of the texts whose sum known.tsv does not list under their id.
declare -A known=()
while IFS=$'\t' read -r id sum _; do
	case ${id} in '' | '#'*) ;; *) known["${id} ${sum}"]=1 ;; esac
done < "${TEXTS}/known.tsv"
unknown=()
while IFS=$'\x1f' read -r number id text; do
	sum=$(base64 -d <<< "${text}" | sha256sum)
	[ -n "${known["${id} ${sum%% *}"]:-}" ] || unknown+=("${number}")
done < <(jq -r '.texts | to_entries[] | [.key, .value.id, (.value.text // "" | @base64)] | join("\u001f")' <<< "${read}")

# The own notices of the work embedded.tsv names, each under the name of its file.
own=()
for file in "${TEXTS}/embedded/"*; do
	[ ! -f "${file}" ] || own+=(--rawfile "${file##*/}" "${file}")
done

if ! missing=$(jq -r -L "${SCRIPT_DIR}" --slurpfile read <(printf '%s' "${read}") --rawfile embedded "${TEXTS}/embedded.tsv" \
	"${own[@]}" '
	include "licences";
	$read[0] as $n
	| ($embedded | rows) as $works
	| ($ARGS.positional[] as $number | "text \($number) is not a whole text of \($n.texts[$number].id) that known.tsv lists"),
	($works[] | . as [$of, $version, $what, $_, $source, $notice]
		| select($notice == "missing" or ($ARGS.named[$notice // ""] // "" | test("\\S") | not))
		| "\($of) \($version): the notice of \($what) is missing in embedded.tsv; its source is \($source)"),
	(.components | recurse(.[].components | arrays) | .[]
	| "\(.group // ""):\(.name)" as $who
	| .version as $version
	| "\($who) \($version)" as $part
	| $n.entries[$part] as $entry
	# The text of a licence, by the name the SBOM or embedded.tsv has for it.
	| def text_of: . as $name | $entry.licences[$name] as $number | $n.texts[$number // ""] as $text
		| if ($text.text // "" | test("\\S") | not) then "\($part): no text of \($name) in the notices"
			elif $text.id != ($name | text_id) then "\($part): text \($number) is one of \($text.id), not of \($name)"
			else empty end;
	if $entry == null then "\($part): no entry in the notices"
	else
		(.licenses[] | (licence_names // [.expression])[] | text_of),
		($entry.files | to_entries[] | select(.value | test("\\S") | not) | "\($part): no text of its file \(.key) in the notices"),
		($works[] | select(.[0] == $who) | . as [$_, $of, $what, $licence, $source, $notice]
			| if $of != $version then "\($part): embedded.tsv tells of \($what) inside version \($of) of this part"
			else
				($licence | text_of),
				(select(any($entry.contains[]; . == "\($what), \($source)") | not) | "\($part): no line in the notices that it contains \($what)"),
				(select($entry.files[$what] != $ARGS.named[$notice // ""])
					| "\($part): the notice of \($what) is not that of embedded/\($notice)")
			end)
	end)' "${SBOM}" --args "${unknown[@]}"); then
	report "${NOTICES}" "cannot be read"
fi
[ -z "${missing}" ] || report "${NOTICES}" "${missing}
run make notices and commit the file"
echo "licence-check: ${SBOM}: every dependency's licence is covered by ${ALLOWLIST}, and ${NOTICES} holds its text"
