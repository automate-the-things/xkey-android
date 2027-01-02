#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Checks that the desktop checkout the developer scripts build the conformance probe from ($GOXKEY_DIR) has the go-xkey layout they use: go.mod, cmd/e2eprobe and cmd/xkey at its root. Exits 1 naming the first missing path. Usage: scripts/goxkey-layout.sh <desktop-xkey-dir>
# Copyright (c) 2025 Jeremy Hahn / Automate The Things, LLC. AGPL-3.0-only (version 3 only) or commercial.

set -euo pipefail

if [ $# -ne 1 ]; then
	echo "usage: $0 <desktop-xkey-dir>" >&2
	exit 2
fi

dir="$1"
for p in go.mod cmd/e2eprobe cmd/xkey; do
	if [ "${p}" = go.mod ] && [ -f "${dir}/${p}" ]; then
		continue
	fi
	if [ "${p}" != go.mod ] && [ -d "${dir}/${p}" ]; then
		continue
	fi
	echo "goxkey-layout: GOXKEY_DIR=${dir} is not a go-xkey checkout: ${dir}/${p} is missing." >&2
	echo "goxkey-layout: set GOXKEY_DIR to a go-xkey checkout, or clone go-xkey next to this repository." >&2
	exit 1
done
