#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Writes the third-party notices: for every component of a CycloneDX JSON SBOM,
# nested ones included, its name, version, project address, licence, copyright
# lines and own NOTICE files, then each licence text once. `make notices` runs it;
# scripts/licence-check.sh and the app's Licences screen read what it writes.
#   scripts/notices.sh <sbom.json> <files.tsv> <notices.md>
# files.tsv holds one line per file of a part, as scripts/notices.init.gradle
# writes it: kind (library, sources, pom), group:name:version and path, with tabs
# between. The kind unfetched names a part with a file that could not be fetched,
# and stops the script. A part whose source is in this repository needs no line:
# the SBOM's property xkey:source:digest-of names its folder.
#
# Everything comes from the files of the part. Where it packs no text of a
# licence it is under, the entry refers to scripts/licence-texts/<SPDX id>.txt.
# Where it holds no copyright line, the entry says so. A licence or a licence text
# that scripts/licence-texts/known.tsv does not list stops the script.
# scripts/licence-texts/embedded.tsv names the work of others inside a part whose
# archive does not tell of it. A line of it without the work's notice stops the
# script.
# Needs bash, jq and the JDK's jar; no network.
set -euo pipefail
export LC_ALL=C

[ $# -eq 3 ] || { echo "usage: $0 <sbom.json> <files.tsv> <notices.md>" >&2; exit 2; }
SBOM=$1 FILES=$2 OUT=$3
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(dirname -- "${SCRIPT_DIR}")
TEXTS=${SCRIPT_DIR}/licence-texts
WORK=$(mktemp -d)
export WORK
trap 'rm -rf "${WORK:?}"' EXIT INT TERM

fail() { echo "notices: $1" >&2; exit 1; }

# The copyright lines of the files named on stdin, NUL after each. Only a line of
# text or of a comment that starts with the word and holds a year counts, so the
# template in the Apache licence does not. A line that ends at the year goes on
# in the next one.
copyright_lines() {
	xargs -0 -r awk 1 | awk '
		{
			gsub(/\r/, "")
			sub(/^[ \t\/*#<!-]+/, "")
			sub(/[ \t]*(\*+\/|-->)?[ \t]*$/, "")
			sub(/ *Use of this source code is governed.*$/, "")
			sub(/&#169;/, "(C)")
			sub(/<br>$/, "")
		}
		year != "" { print year " " $0; year = ""; next }
		tolower($0) ~ /^copyright .*[12][0-9][0-9][0-9]/ {
			if ($0 ~ /^[^0-9]*[0-9, -]+$/) year = $0; else print
		}'
}
export -f copyright_lines

# unjar file: unpacks an archive into the current folder. The options only make
# the many short runs of the JDK start faster.
unjar() { jar -J-XX:TieredStopAtLevel=1 -J-XX:+UseSerialGC -J-XX:-UsePerfData xf "$1"; }
export -f unjar

# collect kind part path: keeps the licence files, the notice files and the
# copyright lines of one archive, POM or folder under $WORK/files/<part>/<kind>.
collect() {
	local kind=$1 path=$3 dir="${WORK:?}/files/${2//[:\/]/_}/$1" from file name
	mkdir -p "${dir:?}/licence" "${dir:?}/notice"
	from=${dir}/unpacked
	case ${kind} in
	folder) from=${path} ;;
	pom)
		printf '%s\0' "${path}" | copyright_lines > "${dir:?}/copyright"
		return
		;;
	*)
		mkdir "${from}"
		(cd "${from}" && unjar "${path}")
		if [[ ${path} == *.aar ]] && [ -f "${from}/classes.jar" ]; then
			mkdir "${from}/classes.jar.unpacked"
			(cd "${from}/classes.jar.unpacked" && unjar ../classes.jar)
		fi
		;;
	esac
	find "${from}" -type f \( -iname 'LICEN[CS]E' -o -iname 'LICEN[CS]E[.-]*' -o -iname 'COPYING*' \
		-o -iname 'NOTICE' -o -iname 'NOTICE[.-]*' \) ! -name '*.class' ! -name '*.java' ! -name '*.kt' | sort |
		while IFS= read -r file; do
			name=${file#"${from}/"}
			name=${name#classes.jar.unpacked/}
			case ${name##*/} in
			[Nn]*) tr -d '\r' < "${file}" > "${dir:?}/notice/${name//\//%}" ;;
			*) tr -d '\r' < "${file}" > "${dir:?}/licence/${name//\//%}" ;;
			esac
		done
	find "${from}" -type f ! -name '*.class' ! -name '*.so' ! -name '*.jar' -print0 | copyright_lines > "${dir:?}/copyright"
	[ "${kind}" = folder ] || rm -rf "${dir:?}/unpacked"
}
export -f collect

# The texts of known.tsv, as "id sum".
declare -A known=()
while IFS=$'\t' read -r id sum _; do
	case ${id} in '' | '#'*) ;; *) known["${id} ${sum}"]=1 ;; esac
done < "${TEXTS}/known.tsv"

# Every line of embedded.tsv has the notice of its work.
while IFS=$'\t' read -r part version what _ source notice; do
	case ${part} in '' | '#'*) continue ;; esac
	[ -n "${notice}" ] && [ "${notice}" != missing ] && [ -s "${TEXTS}/embedded/${notice}" ] \
		|| fail "${part} ${version}: the notice of ${what} is missing; its source is ${source}"
done < "${TEXTS}/embedded.tsv"

# sum_of file: the SHA-256 of its text as it stands between two fences. Sets SUM.
sum_of() {
	SUM=$(awk 1 "$1" | sha256sum)
	SUM=${SUM%% *}
}

# text_number file id: the number of this licence text, a new one if no part
# before had the same text. Sets NUMBER.
declare -A numbers=()
texts=0
text_number() {
	local sum
	sum_of "$1"
	sum="$2 ${SUM}"
	[ -n "${known[${sum}]:-}" ] || fail "$1: known.tsv does not list this text under $2"
	if [ -z "${numbers[${sum}]:-}" ]; then
		texts=$((texts + 1))
		numbers[${sum}]=${texts}
		{
			printf '\n## Text %s: %s\n' "${texts}" "$2"
			fenced "$1"
		} >> "${WORK:?}/texts.md"
	fi
	NUMBER=${numbers[${sum}]}
}

# fenced file: the text of a file between two fences.
fenced() {
	if grep -q '^~~~~' "$1"; then fail "$1: holds a line that ends the text"; fi
	printf '\n~~~~text\n'
	awk 1 "$1"
	printf '~~~~\n'
}

# One line per part: group:name, version, address, folder, its licences (name and
# SPDX id), its licence expressions, and the work of others inside it (name,
# address, notice). \u001f separates the fields, as one may be empty, \u001e the
# members of a field and \u001d what belongs to one member. Every licence has to be
# on the fixed list of known.tsv here, before any file is opened under its name.
jq -r -L "${SCRIPT_DIR}" --rawfile known "${TEXTS}/known.tsv" --rawfile embedded "${TEXTS}/embedded.tsv" '
	include "licences";
	($known | rows | map(.[0])) as $ids
	| ($embedded | rows) as $works
	| [.components | recurse(.[].components | arrays) | .[]] | unique_by([.group, .name, .version]) | .[]
	| "\(.group // ""):\(.name)" as $who
	| .version as $version
	| def stop($why): "notices: \($who) \($version): \($why | gsub("[[:cntrl:]]"; "?"))\n" | halt_error(1);
	[.licenses[] | licence_names // stop("its licence expression \(.expression) cannot be read") | .[]] as $names
	| [$works[] | select(.[0] == $who)] as $inside
	| (first($inside[] | select(.[1] != $version)) // null) as $other
	| if $other != null then stop("embedded.tsv tells of \($other[2]) inside version \($other[1]): look at what this version holds, then change the line") else . end
	| (reduce ($names[], $inside[][3]) as $name ([]; if any(.[]; . == $name) then . else . + [$name] end)) as $all
	| (first($all[] | select(text_id as $id | any($ids[]; . == $id) | not)) // null) as $unknown
	| if $unknown != null then stop("unknown licence \($unknown): known.tsv lists no text of it") else . end
	| (.purl // "") as $purl
	| ([.externalReferences[]? | select(.type == "vcs") | .url] | first) as $vcs
	| ([.properties[]? | select(.name == "xkey:source:digest-of") | .value] | first // "") as $sums
	| [$who, $version,
		($vcs // if $purl | startswith("pkg:github/") then "https://github.com/" + ($purl | ltrimstr("pkg:github/") | split("@")[0])
			else "https://central.sonatype.com/artifact/\(.group)/\(.name)/\(.version)" end),
		($sums | split("/")[:-1] | join("/")),
		([$all[] | "\(.)\u001d\(text_id)"] | join("\u001e")),
		([.licenses[] | .expression | strings | select(spdx(false).licences != [.])] | join("\u001e")),
		([$inside[] | "\(.[2])\u001d\(.[4])\u001d\(.[5])"] | join("\u001e"))]
	| join("\u001f")' "${SBOM}" > "${WORK}/parts"
[ -s "${WORK}/parts" ] || fail "${SBOM}: names no part"

while IFS=$'\t' read -r kind part what; do
	[ "${kind}" != unfetched ] || fail "${part}: could not be fetched: ${what}"
done < "${FILES}"

# Every file of every part, several at a time: the JDK starts once per archive.
{
	while IFS=$'\x1f' read -r name version _ folder _ _ _; do
		[ -z "${folder}" ] || printf 'folder\0%s\0%s\0' "${name}:${version}" "${ROOT}/${folder}"
	done < "${WORK}/parts"
	tr '\t\n' '\0\0' < "${FILES}"
} | xargs -0 -r -n 3 -P 6 bash -euo pipefail -c 'collect "$@"' _ || fail "a file of a part cannot be read"

while IFS=$'\x1f' read -r name version address _ licences expressions works; do
	part="${name} ${version}"
	dir=${name}:${version}
	dir=${WORK}/files/${dir//[:\/]/_}
	[ -d "${dir}" ] || fail "${part}: no file of it in ${FILES}"
	printf '\n## %s\n\n- Project: %s\n' "${part}" "${address}"

	IFS=$'\x1e' read -r -a ids <<< "${licences}"
	IFS=$'\x1e' read -r -a expressions <<< "${expressions}"
	IFS=$'\x1e' read -r -a works <<< "${works}"

	# What the app holds goes before the sources archive. A text both have is kept
	# once; a notice file with another text in the sources is named as theirs.
	own=() notices=() names=()
	unset seen
	declare -A seen=()
	for kind in folder library sources; do
		[ -d "${dir}/${kind}" ] || continue
		while IFS= read -r file; do
			shown=${file##*/}
			shown=${shown//%//}
			sum_of "${file}"
			if [[ ${file} == "${dir}/${kind}/notice/"* ]]; then
				[ -z "${seen["text ${SUM}"]:-}" ] || continue
				[ -z "${seen["name ${shown}"]:-}" ] || shown+=" (${kind})"
				seen["text ${SUM}"]=1 seen["name ${shown}"]=1
				notices+=("${file}") names+=("${shown}")
				continue
			fi
			listed=
			for licence in "${ids[@]}"; do listed+=${known["${licence#*$'\x1d'} ${SUM}"]:-}; done
			[ -n "${listed}" ] || fail "${part}: known.tsv lists its file ${shown} under none of its licences"
			own+=("${file}")
		done < <(find "${dir}/${kind}/licence" "${dir}/${kind}/notice" -type f | sort)
	done

	[ "${#expressions[@]}" -eq 0 ] || printf -- '- Licence expression: %s\n' "${expressions[@]}"
	for licence in "${ids[@]}"; do
		id=${licence#*$'\x1d'}
		licence=${licence%%$'\x1d'*}
		text=
		for file in "${own[@]}"; do
			sum_of "${file}"
			if [ -n "${known["${id} ${SUM}"]:-}" ]; then text=${file} && break; fi
		done
		text=${text:-${TEXTS}/${id}.txt}
		[ -s "${text}" ] || fail "${part}: packs no text of its licence ${licence}, and ${text#"${ROOT}/"} does not exist"
		text_number "${text}" "${id}"
		printf -- '- Licence: %s, text %s\n' "${licence}" "${NUMBER}"
	done
	for work in "${works[@]}"; do
		IFS=$'\x1d' read -r what source notice <<< "${work}"
		printf -- '- Contains: %s, %s\n' "${what}" "${source}"
		notices+=("${TEXTS}/embedded/${notice}") names+=("${what}")
	done

	lines=$(cat "${dir}"/*/copyright | sort -u)
	if [ -n "${lines}" ]; then
		while IFS= read -r line; do printf -- '- %s\n' "${line}"; done <<< "${lines}"
	else
		echo '- The files published for this part hold no copyright line. The address above leads to its project and authors.'
	fi
	# Two icons of the app have the drawing of an icon of a part.
	case ${name} in
	androidx.media3:media3-ui) icon=(ic_chevron_right exo_ic_chevron_right) ;;
	com.google.android.material:material) icon=(ic_check_circle ic_mtrl_checked_circle) ;;
	*) icon=() ;;
	esac
	[ "${#icon[@]}" -eq 0 ] || printf -- '- The icon %s of the app has the drawing of %s in this part.\n' "${icon[@]}"
	for i in "${!notices[@]}"; do
		printf -- '- Notice file: %s\n' "${names[i]}"
		fenced "${notices[i]}"
	done
done < "${WORK}/parts" > "${WORK}/entries.md"

{
	cat <<- 'EOF'
		# Third-party notices

		xKey for Android contains the software parts listed here. Each entry names the
		part, its version, its project, the licence the app uses it under and its
		copyright lines. The licence texts follow after the last part, each one once;
		an entry refers to its text by number. "Contains" names the work of others
		inside a part whose own files do not tell of it.

		`make notices` writes this file from the software bill of materials of the
		release. Do not edit it by hand.
	EOF
	cat "${WORK}/entries.md"
	printf '\n# Licence texts\n'
	cat "${WORK}/texts.md"
} > "${WORK}/notices.md"
cp "${WORK}/notices.md" "${OUT:?}"
echo "notices: ${OUT}: $(wc -l < "${WORK}/parts") parts, ${texts} licence texts"
