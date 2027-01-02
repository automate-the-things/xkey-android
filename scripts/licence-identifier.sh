#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Writes the product's SPDX licence identifier at the head of every tracked
# source file and package description that lacks it, in the comment form of its
# language, and makes the dual-licence text below it say "version 3 only". A
# second run changes nothing. An identifier that is already there and another is
# never replaced: the run fails and names the file.
# With --check it writes nothing and fails on each file a run would change or
# name. A file under another licence belongs in the list below.
# Needs bash, git, awk (any) and GNU sed; `make licence-check` runs the check.
#   scripts/licence-identifier.sh [--check]
set -euo pipefail

LICENCE=AGPL-3.0-only
# An identifier or a licence text counts as the head of a file up to this line.
HEAD_LINES=40

# The files under another licence: path | licence | where it is from. A path that
# ends in / is a folder with all it holds.
OTHERS=(
	"app/src/main/cpp/argon2/ | CC0-1.0 OR Apache-2.0 | the Argon2 reference implementation, github.com/P-H-C/phc-winner-argon2"
	"gradlew | Apache-2.0 | the Gradle wrapper, written by Gradle"
	"gradlew.bat | Apache-2.0 | the Gradle wrapper, written by Gradle"
	"gradle/wrapper/gradle-wrapper.jar | Apache-2.0 | the Gradle wrapper, written by Gradle"
)
# Icons whose shape is the one of Google's Material icons.
for icon in admin apps authenticator calendar check_circle chevron_right cloud_download dashboard delete error expand_more \
	fingerprint key_attestation key_modern laptop lock settings shield smartcard sync usb warning; do
	OTHERS+=("app/src/main/res/drawable/ic_${icon}.xml | Apache-2.0 | Material icons, github.com/google/material-design-icons")
done

# Product files that do not have the line yet: path | reason. They are not under
# another licence. To finish one, remove its entry and run this script.
PENDING=(
	".github/workflows/ | repository settings, changed on their own"
	".github/actionlint.yaml | repository settings, changed on their own"
)

die() { echo "licence-identifier: $1" >&2; exit 1; }

check=0
case $#:${1:-} in
0:) ;;
1:--check) check=1 ;;
*) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac
cd -- "$(dirname -- "$0")/.."

declare -A other=()
folders=()
pending=
for entry in "${PENDING[@]}"; do pending+=${pending:+, }${entry%% | *}; done
for entry in "${OTHERS[@]}" "${PENDING[@]}"; do
	path=${entry%% | *}
	case ${path} in
	*/) folders+=("${path}") ;;
	*) other[${path}]=1 ;;
	esac
done

# Sets kind to the comment form of the file's language; empty when it is neither
# a source file nor a package description, or its format has no comments.
comment_form() {
	local first=
	case ${1##*/} in
	*.kt | *.kts | *.java | *.gradle | *.c | *.cc | *.cpp | *.cxx | *.h | *.hpp | apt-*.conf) kind="slash" ;;
	*.sh | *.bash | *.py | *.yml | *.yaml | *.toml | *.properties | *.pro | *.map | *.cmake | *.mk | \
		CMakeLists.txt | Makefile | Dockerfile | *.Dockerfile) kind="hash" ;;
	*.xml) kind="xml" ;;
	*.*) kind= ;;
	*) # Without an extension: a script, when it says so.
		IFS= read -r first < "$1" 2> /dev/null || true
		if [[ ${first} == '#!'* ]]; then kind="hash"; else kind=; fi
		;;
	esac
}

mapfile -d '' -t tracked < <(git ls-files -z)
wait "$!" || die "git ls-files failed"

declare -A form=()
files=()
for path in "${tracked[@]}"; do
	[ -z "${other[${path}]:-}" ] || continue
	for folder in "${folders[@]}"; do [[ ${path} != "${folder}"* ]] || continue 2; done
	# An empty file has nothing to license; a link is checked as its target.
	if [ ! -s "${path}" ] || [ ! -f "${path}" ] || [ -L "${path}" ]; then continue; fi
	comment_form "${path}"
	[ -n "${kind}" ] || continue
	form[${path}]=${kind}
	files+=("./${path}")
done
[ "${#files[@]}" -gt 0 ] || die "git lists no source file"

# Sets findings to one line per defect, in one pass over the heads:
# missing|other|text <tab> path [<tab> the identifier found].
scan() {
	findings=$(awk -v want="${LICENCE}" -v last="${HEAD_LINES}" '
		function finish() {
			if (file == "") return
			if (!found) print "missing\t" file
			else if (wrong != "") print "other\t" file "\t" wrong
			if (old) print "text\t" file
		}
		FNR == 1 { finish(); file = substr(FILENAME, 3); found = 0; wrong = ""; old = 0 }
		FNR > last { next }
		/^[ \t]*(\/\/|\/\*|#|<!--|\*|~)?[ \t]*SPDX-License-Identifier:/ {
			value = $0
			sub(/^[^:]*:[ \t]*/, "", value)
			sub(/[ \t]*(-->|\*\/)?[ \t\r]*$/, "", value)
			found = 1
			if (value != want) wrong = (value == "" ? "nothing" : value)
			next
		}
		/AGPL-3\.0([^-.0-9]|$)|AGPL-3\.0-or-later|General Public License v3\.0/ { old = 1 }
		END { finish() }' "${files[@]}") || die "the files cannot be read"
}

scan
if [ "${check}" -eq 0 ] && [ -n "${findings}" ]; then
	slash=() hash=() xml=() texts=()
	while IFS=$'\t' read -r what path _; do
		case ${what}:${form[${path}]} in
		missing:slash) slash+=("./${path}") ;;
		missing:hash) hash+=("./${path}") ;;
		missing:xml) xml+=("./${path}") ;;
		text:*) texts+=("./${path}") ;;
		esac
	done <<< "${findings}"

	# put line file...: the line goes first, or second after a shebang, an XML
	# declaration or a Dockerfile's parser directive.
	put() {
		local line=$1
		shift
		[ "$#" -gt 0 ] || return 0
		sed -i -s -e '1{/^\(#!\|<?xml\|# *\(syntax\|escape\|check\) *=\)/!{' -e "i ${line}" -e 'b' -e '}' \
			-e "a ${line}" -e '}' -- "$@"
	}
	put "// SPDX-License-Identifier: ${LICENCE}" "${slash[@]}"
	put "# SPDX-License-Identifier: ${LICENCE}" "${hash[@]}"
	put "<!-- SPDX-License-Identifier: ${LICENCE} -->" "${xml[@]}"
	if [ "${#texts[@]}" -gt 0 ]; then
		sed -i -s -e "1,${HEAD_LINES}{" \
			-e 's/General Public License v3\.0 (AGPL-3\.0)/General Public License, version 3 only (AGPL-3.0-only)/' \
			-e 's/AGPL-3\.0 (see LICENSE)/AGPL-3.0-only (version 3 only, see LICENSE)/' \
			-e 's/AGPL-3\.0\( \/ Commercial\| or commercial\)/AGPL-3.0-only (version 3 only)\1/' \
			-e '}' -- "${texts[@]}"
	fi
	echo "licence-identifier: wrote the line in $((${#slash[@]} + ${#hash[@]} + ${#xml[@]})) files, the text in ${#texts[@]}"
	scan
fi

if [ -n "${findings}" ]; then
	while IFS=$'\t' read -r what path value; do
		case ${what} in
		missing) echo "licence-identifier: ${path}: no SPDX-License-Identifier line; scripts/licence-identifier.sh writes it" ;;
		other) echo "licence-identifier: ${path}: the identifier is ${value}, not ${LICENCE}" ;;
		text) echo "licence-identifier: ${path}: the licence text does not say version 3 only" ;;
		esac
	done <<< "${findings}" >&2
	exit 1
fi
echo "licence-identifier: all ${#files[@]} product files state ${LICENCE}${pending:+; pending: ${pending}}"
