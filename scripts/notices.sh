#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Writes the third-party notices: for every component of a CycloneDX JSON SBOM,
# nested ones included, its name, version, project address, licence, copyright
# lines and own NOTICE files, then each licence text once. `make notices` runs it;
# scripts/licence-check.sh and the app's Licences screen read what it writes.
#   scripts/notices.sh <sbom.json> <files.tsv> <notices.md>
# files.tsv holds one line per file of a part, as scripts/notices.init.gradle
# writes it: kind (library, sources, pom), group:name:version and path, with tabs
# between. A part whose source is in this repository needs no line: the SBOM's
# property xkey:source:digest-of names its folder.
#
# Everything comes from the files of the part. Where it packs no text of a
# licence it is under, the entry refers to scripts/licence-texts/<SPDX id>.txt.
# Where it holds no copyright line, the entry says so.
# Needs bash, jq and the JDK's jar; no network.
set -euo pipefail
export LC_ALL=C

[ $# -eq 3 ] || { echo "usage: $0 <sbom.json> <files.tsv> <notices.md>" >&2; exit 2; }
SBOM=$1 FILES=$2 OUT=$3
SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(dirname -- "${SCRIPT_DIR}")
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

# licence_of file: the SPDX id of a licence text, empty for one not known here.
licence_of() {
	local text
	text=$(tr -s ' \t\n' '   ' < "$1")
	case ${text} in
	*'Apache License Version 2.0, January 2004'*) echo Apache-2.0 ;;
	*'Permission is hereby granted, free of charge, to any person obtaining a copy'*) echo MIT ;;
	*'Redistribution and use in source and binary forms'*'Neither the name'*) echo BSD-3-Clause ;;
	esac
}

# text_number file id: the number of this licence text, a new one if no part
# before had the same text. Sets NUMBER.
declare -A numbers=()
texts=0
text_number() {
	local sum
	sum=$(sha256sum < "$1")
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

# One line per part: group:name, version, address, folder, and its licences with
# commas between. \u001f separates them, as a field may be empty.
jq -r '
	[.components | recurse(.[].components | arrays) | .[]] | unique_by([.group, .name, .version]) | .[]
	| (.purl // "") as $purl
	| ([.externalReferences[]? | select(.type == "vcs") | .url] | first) as $vcs
	| ([.properties[]? | select(.name == "xkey:source:digest-of") | .value] | first // "") as $sums
	| ["\(.group // ""):\(.name)", .version,
		($vcs // if $purl | startswith("pkg:github/") then "https://github.com/" + ($purl | ltrimstr("pkg:github/") | split("@")[0])
			else "https://central.sonatype.com/artifact/\(.group)/\(.name)/\(.version)" end),
		($sums | split("/")[:-1] | join("/")),
		([.licenses[] | .license.id // .license.name // "expression \(.expression)"] | join(","))]
	| join("\u001f")' "${SBOM}" > "${WORK}/parts"
[ -s "${WORK}/parts" ] || fail "${SBOM}: names no part"

# Every file of every part, several at a time: the JDK starts once per archive.
{
	while IFS=$'\x1f' read -r name version _ folder _; do
		[ -z "${folder}" ] || printf 'folder\0%s\0%s\0' "${name}:${version}" "${ROOT}/${folder}"
	done < "${WORK}/parts"
	tr '\t\n' '\0\0' < "${FILES}"
} | xargs -0 -r -n 3 -P 6 bash -euo pipefail -c 'collect "$@"' _ || fail "a file of a part cannot be read"

while IFS=$'\x1f' read -r name version address _ licences; do
	part="${name} ${version}"
	dir=${name}:${version}
	dir=${WORK}/files/${dir//[:\/]/_}
	[ -d "${dir}" ] || fail "${part}: no file of it in ${FILES}"
	printf '\n## %s\n\n- Project: %s\n' "${part}" "${address}"

	# What the app holds goes before the sources archive, which may say it again.
	own=() notices=()
	for kind in folder library sources; do
		[ "${#own[@]}" -gt 0 ] || mapfile -t own < <(find "${dir}/${kind}/licence" -type f 2> /dev/null | sort)
		[ "${#notices[@]}" -gt 0 ] || mapfile -t notices < <(find "${dir}/${kind}/notice" -type f 2> /dev/null | sort)
	done

	IFS=, read -r -a ids <<< "${licences}"
	for licence in "${ids[@]}"; do
		# The name Bouncy Castle has for the MIT licence; see docs/licence-allowlist.
		id=${licence/#Bouncy Castle Licence/MIT}
		text=
		for file in "${own[@]}"; do
			if [ "$(licence_of "${file}")" = "${id}" ]; then text=${file} && break; fi
		done
		text=${text:-${SCRIPT_DIR}/licence-texts/${id}.txt}
		[ -s "${text}" ] || fail "${part}: packs no text of its licence ${licence}, and ${text#"${ROOT}/"} does not exist"
		text_number "${text}" "${id}"
		printf -- '- Licence: %s, text %s\n' "${licence}" "${NUMBER}"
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
	for file in "${notices[@]}"; do
		shown=${file##*/}
		printf -- '- Notice file: %s\n' "${shown//%//}"
		fenced "${file}"
	done
done < "${WORK}/parts" > "${WORK}/entries.md"

{
	cat <<- 'EOF'
		# Third-party notices

		xKey for Android contains the software parts listed here. Each entry names the
		part, its version, its project, the licence the app uses it under and its
		copyright lines. The licence texts follow after the last part, each one once;
		an entry refers to its text by number.

		`make notices` writes this file from the software bill of materials of the
		release. Do not edit it by hand.
	EOF
	cat "${WORK}/entries.md"
	printf '\n# Licence texts\n'
	cat "${WORK}/texts.md"
} > "${WORK}/notices.md"
cp "${WORK}/notices.md" "${OUT:?}"
echo "notices: ${OUT}: $(wc -l < "${WORK}/parts") parts, ${texts} licence texts"
