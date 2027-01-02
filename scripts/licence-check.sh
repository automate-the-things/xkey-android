#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Checks every component of a CycloneDX JSON SBOM, nested ones included, against
# a licence allowlist; docs/licence-allowlist describes the format at its top.
# The SBOM's own component, the app, must state AGPL-3.0-only and nothing else.
# Prints one line per dependency the list does not cover and exits 1. Whatever
# it cannot read (either file, a list line, a licence expression) fails too.
# Needs bash and jq, no network; `make licence-check` runs it.
#   scripts/licence-check.sh <sbom.json> <allowlist>
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 <sbom.json> <allowlist>" >&2; exit 2; }
SBOM=$1 ALLOWLIST=$2
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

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

# An expression joins operands with AND and OR, AND binding tighter. An operand
# is an identifier, an identifier WITH an identifier (one licence, never the bare
# first), or an expression in parentheses. Any other is unknown, whatever its
# well-formed parts say.
if ! uncovered=$(jq -r --argjson list "${list}" '
	def text: type == "string" and test("\\S");
	def listed($who; $kind): . as $licence
		| any($list.entries[]; .kind == $kind and .who == $who and .licence == $licence);
	def id_ok($who): . as $id | any($list.ids[]; . == $id) or listed($who; "exception");
	# "t" or "f", the value of a list of values joined by & and |.
	def value: if any(split("|")[]; split("&") | all(.[]; . == "t")) then "t" else "f" end;
	# Replaces each innermost group by its value until no well-formed one is left.
	def ungrouped: gsub("\\((?<in>[tf]([&|][tf])*)\\)"; .in | value) as $next
		| if $next == . then . else $next | ungrouped end;
	# Whether the list covers an expression; null when it is malformed. Every
	# operand becomes t or f and every operator & or |, characters no expression
	# may hold; what is not part of the grammar stays and spoils the last test.
	def covered($who):
		if test("[^A-Za-z0-9.+:() -]") then null
		else [scan("[()]|[^() ]+")] | join(" ")
			| gsub("(?<![^ ])(?<licence>(?!(AND|OR|WITH)( |\\z))[A-Za-z0-9][A-Za-z0-9.+:-]*( WITH (?!(AND|OR|WITH)( |\\z))[A-Za-z0-9][A-Za-z0-9.+-]*)?)(?![^ ])";
				if .licence | id_ok($who) then "t" else "f" end)
			| split(" ") | map({AND: "&", OR: "|"}[.] // .) | join("") | ungrouped
			| if test("\\A[tf]([&|][tf])*\\z") then value == "t" else null end
		end;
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
echo "licence-check: ${SBOM}: every dependency's licence is covered by ${ALLOWLIST}"
