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

# The flag is defined when a line outside a // comment holds the Go string
# literal "enable-tcp" (as in flag.Bool("enable-tcp", ...)).
while IFS= read -r line || [ -n "${line}" ]; do
	code=${line%%//*}
	if [[ ${code} == *'"enable-tcp"'* ]]; then
		echo "--enable-tcp ${addr}"
		exit 0
	fi
done < "${src}"
echo "${addr}"
