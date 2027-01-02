#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Prints the desktop probe's arguments for one TCP address: `--enable-tcp <host:port>` when the probe source in the desktop checkout registers a flag of that name without a value, otherwise `<host:port>` alone. Usage: scripts/e2eprobe-args.sh <desktop-xkey-dir> <host:port>
# Copyright (c) 2025 Jeremy Hahn / Automate The Things, LLC. AGPL-3.0-only (version 3 only) or commercial.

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

# clean <go file>: sets CODE to the lines of the file without its comments and
# literals. A string literal on one line whose whole value is enable-tcp becomes
# "enable-tcp", quoted or backquoted; every other string or rune literal becomes
# _, so its text never counts. A comment becomes blank.
clean() {
	local line code rest head state=''
	CODE=()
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
					if [ "${head}" = enable-tcp ]; then
						code+='"enable-tcp"'
					else
						code+=_
					fi
					rest=${rest:${#head}+1}
				else
					code+=_
					state=raw
					break
				fi
				;;
			*)
				head=${rest:0:1}
				rest=${rest:1}
				if { [ "${head}" = '"' ] && [[ ${rest} =~ ${dq} ]]; } ||
					{ [ "${head}" = "'" ] && [[ ${rest} =~ ${rq} ]]; }; then
					if [ "${head}${BASH_REMATCH[1]}" = '"enable-tcp"' ]; then
						code+='"enable-tcp"'
					else
						code+=_
					fi
					rest=${rest:${#BASH_REMATCH[1]}}
				else
					# Unterminated: the literal ends with the line.
					code+=_
					break
				fi
				;;
			esac
		done
		CODE+=("${code}")
	done < "$1"
}

# method <name>: for a call that registers a flag without a value, sets WANT to
# its number of arguments and POS to the place of the flag's name among them;
# sets both to 0 for any other name. The number of arguments tells
# flag.Bool(name, value, usage) from a log attribute such as slog.Bool(key, v).
method() {
	case $1 in
	Bool | BoolFunc) WANT=3 POS=1 ;;
	BoolP | BoolFuncP) WANT=4 POS=1 ;;
	Var) WANT=3 POS=2 ;;
	VarP | BoolVar) WANT=4 POS=2 ;;
	BoolVarP) WANT=5 POS=2 ;;
	*) WANT=0 POS=0 ;;
	esac
}

# declares <in group> <statement>: adds the name to DECLARED when the statement
# is a const, var or := declaration of one name with the value enable-tcp. In a
# const or var group the statement has no keyword of its own. The blank
# identifier is no name: clean writes other literals the same way.
declares() {
	local decl='^(const |var )?([^][ (){}.,=:"]+)( string)?(:?=)"enable-tcp"$'
	[[ $2 =~ ${decl} ]] || return 0
	[ "${BASH_REMATCH[2]}" != _ ] || return 0
	case "${BASH_REMATCH[1]}|${BASH_REMATCH[3]}|${BASH_REMATCH[4]}" in
	'||:=' | 'const |'*'|=' | 'var |'*'|=') ;;
	'|'*'|=') [ "$1" = 1 ] || return 0 ;;
	*) return 0 ;;
	esac
	DECLARED+="${BASH_REMATCH[2]} "
}

# scan: reads CODE once and sets the array NAMES to the name arguments of its
# flag registrations, and DECLARED to the identifiers it declares as enable-tcp,
# each with a space before and after it. Every open bracket has a level, which
# holds the text since its last separator, without white space except between two
# words; a call's level also counts the arguments.
scan() {
	local i rest tok prev before gap d=0 WANT POS
	local text=('') group=(0) want=(0) pos=(0) count=(0) name=('')
	NAMES=()
	DECLARED=' '
	for ((i = 0; i < ${#CODE[@]}; i++)); do
		rest=${CODE[i]}
		prev=''
		before=''
		gap=''
		while :; do
			rest=${rest#"${rest%%[![:space:]]*}"}
			[ -n "${rest}" ] || break
			# A word ends at white space or at one of Go's operators.
			tok=${rest%%[][[:space:]'(){}.,;:=+*/&|^<>!%"~-']*}
			if [ -n "${tok}" ]; then
				rest=${rest:${#tok}}
				text[d]+=${gap}${tok}
				gap=' '
				before=${prev}
				prev=${tok}
				continue
			fi
			gap=''
			tok=${rest:0:1}
			rest=${rest:1}
			case ${tok} in
			'(' | '[' | '{')
				WANT=0
				POS=0
				# After func or a receiver the name is declared, not called.
				if [ "${tok}" = '(' ] && [ "${before}" != func ] && [ "${before}" != ')' ]; then
					method "${prev}"
				fi
				group[d + 1]=0
				case "${text[d]}${tok}" in
				'const(' | 'var(') group[d + 1]=1 ;;
				esac
				text[d]+=${tok}
				d=$((d + 1))
				text[d]=''
				want[d]=${WANT}
				pos[d]=${POS}
				count[d]=0
				name[d]=''
				;;
			')' | ']' | '}')
				if [ "${want[d]}" -gt 0 ]; then
					# No text after the last comma: it was a trailing one.
					if [ -n "${text[d]}" ]; then
						count[d]=$((count[d] + 1))
						[ "${count[d]}" -ne "${pos[d]}" ] || name[d]=${text[d]}
					fi
					[ "${count[d]}" -ne "${want[d]}" ] || NAMES+=("${name[d]}")
				else
					declares "${group[d]}" "${text[d]}"
				fi
				if [ "${d}" -gt 0 ]; then
					d=$((d - 1))
				fi
				text[d]+=${tok}
				;;
			',')
				if [ "${want[d]}" -gt 0 ]; then
					count[d]=$((count[d] + 1))
					[ "${count[d]}" -ne "${pos[d]}" ] || name[d]=${text[d]}
					text[d]=''
				else
					text[d]+=,
				fi
				;;
			';')
				declares "${group[d]}" "${text[d]}"
				text[d]=''
				;;
			'"')
				# clean leaves no other quoted literal than this one.
				tok='"enable-tcp"'
				rest=${rest:${#tok}-1}
				text[d]+=${tok}
				;;
			*) text[d]+=${tok} ;;
			esac
			before=${prev}
			prev=${tok}
		done
		# A line's end separates statements, but not the arguments of a call.
		if [ "${want[d]}" -eq 0 ]; then
			declares "${group[d]}" "${text[d]}"
			text[d]=''
		fi
	done
}

# defines_flag_name <go file>: true when a line of the file defines FlagName as
# enable-tcp.
defines_flag_name() {
	local i def='^[[:space:]]*(const[[:space:]]+)?FlagName([[:space:]]+string)?[[:space:]]*=[[:space:]]*"enable-tcp"[[:space:]]*$'
	clean "$1"
	for ((i = 0; i < ${#CODE[@]}; i++)); do
		if [[ ${CODE[i]} =~ ${def} ]]; then
			return 0
		fi
	done
	return 1
}

# The probe has the flag when a registration (see method) on any receiver, or on
# none, has as its whole name argument the literal "enable-tcp", an identifier
# which main.go declares with that value, or the constant tcpoptin.FlagName when
# internal/tcpoptin/tcpoptin.go of the same checkout gives it that value.
# Anything else, a use the scan does not know included, gives the address alone.
clean "${src}"
scan
uses_optin=0
for ((i = 0; i < ${#NAMES[@]}; i++)); do
	if [ "${NAMES[i]}" = '"enable-tcp"' ] || [[ ${DECLARED} == *" ${NAMES[i]} "* ]]; then
		echo "--enable-tcp ${addr}"
		exit 0
	fi
	[ "${NAMES[i]}" != tcpoptin.FlagName ] || uses_optin=1
done
if [ "${uses_optin}" = 1 ]; then
	optin="$1/internal/tcpoptin/tcpoptin.go"
	if [ -r "${optin}" ] && defines_flag_name "${optin}"; then
		echo "--enable-tcp ${addr}"
		exit 0
	fi
	echo "e2eprobe-args: ${optin} does not define FlagName as \"enable-tcp\"; passing the address alone" >&2
fi
echo "${addr}"
