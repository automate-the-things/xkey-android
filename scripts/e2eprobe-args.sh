#!/usr/bin/env bash
# Prints the desktop probe's arguments for one TCP address: `--enable-tcp <host:port>` when the probe source in the desktop checkout defines that flag, otherwise `<host:port>` alone. Usage: scripts/e2eprobe-args.sh <desktop-xkey-dir> <host:port>
# Copyright (c) 2025 Jeremy Hahn / Automate The Things, LLC. AGPL-3.0 or commercial.

set -euo pipefail

if [ $# -ne 2 ]; then
	echo "usage: $0 <desktop-xkey-dir> <host:port>" >&2
	exit 2
fi

src="$1/cmd/e2eprobe/main.go"
addr="$2"

if [ ! -r "${src}" ]; then
	echo "e2eprobe-args: cannot read ${src}; passing the address alone" >&2
	echo "${addr}"
	exit 0
fi

# code_has <go file> <regex>: true when a line of the file matches outside its
# comments. A /* after a quote on its line is taken as part of a string.
code_has() {
	local line code rest in_block=0
	while IFS= read -r line || [ -n "${line}" ]; do
		code=''
		rest=${line}
		while [ -n "${rest}" ]; do
			if [ "${in_block}" = 1 ]; then
				[[ ${rest} == *'*/'* ]] || break
				rest=${rest#*'*/'}
				in_block=0
			elif [[ ${rest%%//*} == *'/*'* && ${rest%%'/*'*} != *[\"\`]* ]]; then
				code+="${rest%%'/*'*} "
				rest=${rest#*'/*'}
				in_block=1
			else
				code+=${rest%%//*}
				break
			fi
		done
		if [[ ${code} =~ $2 ]]; then
			return 0
		fi
	done < "$1"
	return 1
}

# The flag is defined by the Go string literal, as in
# flag.Bool("enable-tcp", ...), or by the constant tcpoptin.FlagName when
# internal/tcpoptin/tcpoptin.go of the same checkout gives it that value.
if code_has "${src}" '"enable-tcp"'; then
	echo "--enable-tcp ${addr}"
	exit 0
fi
if code_has "${src}" '(^|[^[:alnum:]_.])tcpoptin\.FlagName([^[:alnum:]_]|$)'; then
	optin="$1/internal/tcpoptin/tcpoptin.go"
	if [ -r "${optin}" ] &&
		code_has "${optin}" '^[[:space:]]*(const[[:space:]]+)?FlagName([[:space:]]+string)?[[:space:]]*=[[:space:]]*"enable-tcp"[[:space:]]*$'; then
		echo "--enable-tcp ${addr}"
		exit 0
	fi
	echo "e2eprobe-args: ${optin} does not define FlagName as \"enable-tcp\"; passing the address alone" >&2
fi
echo "${addr}"
