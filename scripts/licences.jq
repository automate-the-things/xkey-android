# SPDX-License-Identifier: AGPL-3.0-only
# How scripts/notices.sh and scripts/licence-check.sh read licence names, and the
# two lists in scripts/licence-texts. Use: jq -L scripts 'include "licences"; ...'

# The fields of each line of a list, without its comments.
def rows: [split("\n")[] | select(test("\\S") and (startswith("#") | not)) | split("\t")];

# The SPDX id a licence name stands for. Bouncy Castle publishes the text of the
# MIT licence under a name of its own; see docs/licence-allowlist.
def text_id: if . == "Bouncy Castle Licence" then "MIT" else . end;

# An SPDX expression: {licences, covered}, or null when it is malformed. licences
# are its operands, each once; covered says whether the operands for which listed
# is true are enough for it. AND and OR join operands, AND binding tighter. An
# operand is an identifier, an identifier WITH an identifier (one licence, never
# the bare first), or an expression in parentheses. Any other is malformed,
# whatever its well-formed parts say.
def spdx(listed):
	# "t" or "f", the value of a list of values joined by & and |.
	def value: if any(split("|")[]; split("&") | all(.[]; . == "t")) then "t" else "f" end;
	# Replaces each innermost group by its value until no well-formed one is left.
	def ungrouped: gsub("\\((?<in>[tf]([&|][tf])*)\\)"; .in | value) as $next
		| if $next == . then . else $next | ungrouped end;
	"(?<![^ ])(?<licence>(?!(AND|OR|WITH)( |\\z))[A-Za-z0-9][A-Za-z0-9.+:-]*( WITH (?!(AND|OR|WITH)( |\\z))[A-Za-z0-9][A-Za-z0-9.+-]*)?)(?![^ ])" as $operand
	# Every operand becomes t or f and every operator & or |, characters no
	# expression may hold; what is not part of the grammar stays and spoils the
	# last test.
	| if test("[^A-Za-z0-9.+:() -]") then null
	  else ([scan("[()]|[^() ]+")] | join(" ")) as $words
		| ($words | gsub($operand; if .licence | listed then "t" else "f" end)
			| split(" ") | map({AND: "&", OR: "|"}[.] // .) | join("") | ungrouped) as $value
		| if $value | test("\\A[tf]([&|][tf])*\\z") then
			{licences: ([$words | match($operand; "g").captures[] | select(.name == "licence").string] | unique),
			 covered: ($value | value == "t")}
		  else null end
	  end;

# The licence names of one entry of .licenses in an SBOM: the operands of an
# expression, else the id or the name. null when the expression is malformed.
def licence_names:
	if .expression != null then .expression | spdx(false) | if . == null then null else .licences end
	else [.license.id // .license.name] end;
