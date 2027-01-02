#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Fails, naming file and line, when a runner-provided value (a proxy, cache, mirror or registry address) could reach an image build as a build argument or ENV: the image history and config record both. Such a value goes in as a BuildKit secret (the header comment of build/docker/devcontainer/Dockerfile). Scans ARG and ENV in every Dockerfile, build arguments on the command lines of the Makefile, scripts/*.sh and the workflows, and the workflows' build-args entries. Runs its own fixtures first, then the repository's files.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
FAILED=0

# A name is refused when, upper-cased, it matches BAD and is not in ALLOWED.
BAD='PROXY|_CACHE_URL|CACHE_HOST|CACHE_ADDR|MIRROR|_ADDR|_HOST|GOPROXY|NPM_CONFIG_REGISTRY|PIP_INDEX_URL|^DEVCACHE_'
ALLOWED=' TARGETARCH BASE_IMAGE GOLANG_IMAGE APT_INDEX_SUM APK_INDEX_SUM '
# A build argument flag and the name it sets (an optional quote before it).
RE_FLAG='--build-arg(=|[[:space:]]+)["]?([A-Za-z_][A-Za-z0-9_]*)'
# NAME= at the start or after a space, comma, quote or [ (ENV pairs, build-args entries).
RE_PAIR='(^|[[:space:],"[])([A-Za-z_][A-Za-z0-9_]*)='
HITS=0

# name <file> <line> <what> <name>: reports the name when it is refused.
name() {
	local n=${4^^}
	case ${ALLOWED} in *" ${n} "*) return 0 ;; esac
	[[ ${n} =~ ${BAD} ]] || return 0
	echo "$1:$2: $3 $4: a runner-provided address reaches the image as a BuildKit secret, never as a build argument or ENV"
	HITS=$((HITS + 1))
}

# pairs <file> <line> <what> <text>: every NAME= in the text.
pairs() {
	local r=$4 m
	while [[ ${r} =~ ${RE_PAIR} ]]; do
		m=${BASH_REMATCH[0]}
		name "$1" "$2" "$3" "${BASH_REMATCH[2]}"
		r=${r#*"${m}"}
	done
}

# flags <file> <line> <text>: every build argument flag on the line.
flags() {
	local r=$3 m
	while [[ ${r} =~ ${RE_FLAG} ]]; do
		m=${BASH_REMATCH[0]}
		name "$1" "$2" "--build-arg" "${BASH_REMATCH[2]}"
		r=${r#*"${m}"}
	done
}

# instruction <file> <line> <text>: ARG names every word; ENV its first word and every NAME= after it.
instruction() {
	local re='^[[:space:]]*([Aa][Rr][Gg]|[Ee][Nn][Vv])[[:space:]]+(.*)$' kind rest w words
	[[ $3 =~ ${re} ]] || return 0
	kind=${BASH_REMATCH[1]^^}
	rest=${BASH_REMATCH[2]}
	if [ "${kind}" = ARG ]; then
		read -ra words <<< "${rest}"
		for w in "${words[@]}"; do name "$1" "$2" ARG "${w%%=*}"; done
	else
		w=${rest%%[[:space:]]*}
		name "$1" "$2" ENV "${w%%=*}"
		pairs "$1" "$2" ENV "${rest#"${w}"}"
	fi
}

# dockerfile <file> <path>: each instruction, continuation lines joined, at the line it starts on.
dockerfile() {
	local n=0 start=0 text='' line
	while IFS= read -r line || [ -n "${line}" ]; do
		n=$((n + 1))
		[ -n "${text}" ] || start=${n}
		if [[ ${line} == *\\ ]]; then
			text+="${line%\\} "
			continue
		fi
		text+=${line}
		instruction "$2" "${start}" "${text}"
		text=
	done < "$1"
	[ -z "${text}" ] || instruction "$2" "${start}" "${text}"
}

# commands <file> <path>: build argument flags on every line (Makefile, scripts).
commands() {
	local n=0 line
	while IFS= read -r line || [ -n "${line}" ]; do
		n=$((n + 1))
		flags "$2" "${n}" "${line}"
	done < "$1"
}

# workflow <file> <path>: build argument flags, and build-args: inline or as a block of deeper-indented entries.
workflow() {
	local n=0 line lead ind=-1 v re='^([[:space:]]*)(-[[:space:]]+)?build-args:[[:space:]]*(.*)$'
	while IFS= read -r line || [ -n "${line}" ]; do
		n=$((n + 1))
		flags "$2" "${n}" "${line}"
		if [ "${ind}" -ge 0 ]; then
			[[ ! ${line} =~ ^[[:space:]]*(#.*)?$ ]] || continue
			lead=${line%%[^[:space:]]*}
			if [ "${#lead}" -gt "${ind}" ]; then
				pairs "$2" "${n}" build-args "${line#"${lead}"}"
				continue
			fi
			ind=-1
		fi
		[[ ${line} =~ ${re} ]] || continue
		v=${BASH_REMATCH[3]}
		case ${v} in
		'' | '#'* | '|'* | '>'*) ind=${#BASH_REMATCH[1]} ;;
		*) pairs "$2" "${n}" build-args "${v}" ;;
		esac
	done < "$1"
}

# scan <root>: every hit under the root's tracked and untracked (not ignored) files; fails on any.
scan() {
	local f
	HITS=0
	while IFS= read -r f; do
		case ${f} in
		*Dockerfile*) dockerfile "$1/${f}" "${f}" ;;
		.github/workflows/*) workflow "$1/${f}" "${f}" ;;
		*) commands "$1/${f}" "${f}" ;;
		esac
	done < <(git -C "$1" ls-files -co --exclude-standard -- '*Dockerfile*' '*.Dockerfile' Makefile '*.mk' 'scripts/*.sh' \
		'.github/workflows/*.yml' '.github/workflows/*.yaml')
	[ "${HITS}" -eq 0 ]
}

# fixture <case> <path> <content>: a fresh tree holding one file; prints its directory.
fixture() {
	local d="${T}/$1"
	mkdir -p "${d}/$(dirname "$2")"
	printf '%s\n' "$3" > "${d}/$2"
	git -C "${d}" init -q
	echo "${d}"
}

# expect <fail|pass> <case> <dir> [<the line the output names>]
expect() {
	local out rc=0
	out=$(scan "$3") || rc=$?
	if { [ "$1" = fail ] && [ "${rc}" -ne 0 ] && [[ ${out} == *"$4"* ]]; } || { [ "$1" = pass ] && [ "${rc}" -eq 0 ]; }; then
		echo "ok   $2"
	else
		echo "FAIL $2 (rc ${rc})"
		[ -z "${out}" ] || printf '%s\n' "${out}"
		FAILED=1
	fi
}

BA=--build-arg
expect fail "a Dockerfile ARG APT_PROXY fails" \
	"$(fixture arg Dockerfile $'FROM scratch\nARG APT_PROXY=')" "Dockerfile:2: ARG APT_PROXY"
expect fail "a Dockerfile ENV GOPROXY=x fails" \
	"$(fixture env build/x.Dockerfile $'FROM scratch\nENV GOPROXY=x')" "build/x.Dockerfile:2: ENV GOPROXY"
expect fail "a continued, lower-case ENV name fails at the line it starts on" \
	"$(fixture cont Dockerfile $'FROM scratch\nENV A=1 \\\n    devcache_url=x')" "Dockerfile:2: ENV devcache_url"
expect fail "a Makefile build argument HTTP_PROXY fails" \
	"$(fixture make Makefile "$(printf "img:\n\tdocker build %s HTTP_PROXY=\$(X) ." "${BA}")")" "Makefile:2: ${BA} HTTP_PROXY"
expect fail "a workflow build-args block naming NPM_CONFIG_REGISTRY fails" \
	"$(fixture wf .github/workflows/build.yml 'jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/build-push-action@v6
        with:
          build-args: |
            BASE_IMAGE=x
            NPM_CONFIG_REGISTRY=x
          push: false')" ".github/workflows/build.yml:9: build-args NPM_CONFIG_REGISTRY"
expect pass "the allowed names pass" \
	"$(fixture allowed Dockerfile $'ARG BASE_IMAGE\nARG GOLANG_IMAGE\nFROM scratch\nARG TARGETARCH\nARG APT_INDEX_SUM= APK_INDEX_SUM=\nENV JAVA_HOME=/opt/jbr')"
expect pass "the repository's current files pass" "${ROOT}"

[ "${FAILED}" -eq 0 ] || { echo "image-build-args-test: FAILED" >&2; exit 1; }
echo "image-build-args-test: ok"
