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
# comments. String and rune literals are followed, so a comment marker inside one
# is text; their text is matched too, except that of a backquoted string spanning
# lines, which is dropped.
code_has() {
	local line code rest head state=''
	# The rest of a "..." or '...' literal, up to its unescaped closing quote.
	local dq='^(([^"\\]|\\.)*")' rq='^(([^'\''\\]|\\.)*'\'')'
	while IFS= read -r line || [ -n "${line}" ]; do
		code=''
		rest=${line}
		while [ -n "${rest}" ]; do
			case ${state} in
			block)
				[[ ${rest} == *'*/'* ]] || break
				rest=${rest#*'*/'}
				state=''
				continue
				;;
			raw)
				[[ ${rest} == *'`'* ]] || break
				rest=${rest#*'`'}
				code+='`'
				state=''
				continue
				;;
			esac
			head=${rest%%[\"\'\`/]*}
			code+=${head}
			rest=${rest:${#head}}
			case ${rest} in
			'') ;;
			//*) break ;;
			'/*'*)
				code+=' '
				rest=${rest:2}
				state=block
				;;
			/*)
				code+=/
				rest=${rest:1}
				;;
			'`'*)
				rest=${rest:1}
				if [[ ${rest} == *'`'* ]]; then
					head=${rest%%'`'*}
					code+="\`${head}\`"
					rest=${rest:${#head}+1}
				else
					code+='`'
					state=raw
					break
				fi
				;;
			*)
				head=${rest:0:1}
				rest=${rest:1}
				if { [ "${head}" = '"' ] && [[ ${rest} =~ ${dq} ]]; } ||
					{ [ "${head}" = "'" ] && [[ ${rest} =~ ${rq} ]]; }; then
					code+=${head}${BASH_REMATCH[1]}
					rest=${rest:${#BASH_REMATCH[1]}}
				else
					# Unterminated: the literal ends with the line.
					code+=${head}${rest}
					break
				fi
				;;
			esac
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
