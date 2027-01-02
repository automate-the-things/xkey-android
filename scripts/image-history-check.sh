#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# image-history-check.sh <image>...: fails when the history (`docker history
# --no-trunc`) or the config (`docker inspect`) of an image holds a cache
# address or a proxy setting. `make image-history-check`.
#
# A cache address is the value of any non-empty DEVCACHE_* variable in this
# script's environment; the markers are what a build arg or a baked proxy
# leaves behind. The apt RUN steps print `Acquire::http::Proxy "%s"` from a
# secret mount, so only a proxy line with a literal value counts. Only the
# image, where (history or config) and which marker or variable matched are
# printed, never a value.
set -euo pipefail

[ $# -gt 0 ] || { echo "usage: $0 <image>..." >&2; exit 2; }

# name|extended regex: a proxy setting left in a layer command or the config.
markers=(
	'APT_PROXY|APT_PROXY'
	'Acquire::http::Proxy|Acquire::http::Proxy \\?"[^%]'
	'GOPROXY=|GOPROXY='
	'npm_config_registry|npm_config_registry'
)
# 01proxy is the apt config file name; the apt steps name it in their RUN, so
# it counts in the config only.
config_markers=('01proxy|01proxy')

values=()
for name in $(compgen -v DEVCACHE_ || true); do
	if [ -n "${!name}" ]; then values+=("${name}"); fi
done

fail=0
# scan <image> <where> <text> <marker>...: report each marker or value found.
scan() {
	local img=$1 where=$2 text=$3 m name
	shift 3
	for m in "$@"; do
		if grep -Eq -- "${m#*|}" <<< "${text}"; then
			echo "image-history-check: ${img}: the ${where} holds ${m%%|*}" >&2
			fail=1
		fi
	done
	for name in "${values[@]}"; do
		if grep -Fq -- "${!name}" <<< "${text}"; then
			echo "image-history-check: ${img}: the ${where} holds the value of ${name}" >&2
			fail=1
		fi
	done
}

for img in "$@"; do
	history=$(docker history --no-trunc --format '{{.CreatedBy}}' "${img}") \
		|| { echo "image-history-check: cannot read the history of ${img}" >&2; exit 1; }
	config=$(docker inspect --type image "${img}") \
		|| { echo "image-history-check: cannot inspect ${img}" >&2; exit 1; }
	scan "${img}" history "${history}" "${markers[@]}"
	scan "${img}" config "${config}" "${markers[@]}" "${config_markers[@]}"
done

if [ "${fail}" -ne 0 ]; then
	echo "image-history-check: a cache address or proxy setting is in an image; pass it as a BuildKit secret, never a build arg or ENV" >&2
	exit 1
fi
echo "image-history-check: ok ($# image(s))"
