#!/usr/bin/env bash
# The (f) checks match shell source text, so their strings stay unexpanded.
# shellcheck disable=SC2016
# Tests scripts/e2eprobe-args.sh, the desktop probe's arguments, offline against
# fake old and new probe sources, and that dev-interactive.sh and the e2e-setup
# hint use it. `make e2eprobe-args-test`.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="${ROOT}/scripts/e2eprobe-args.sh"
T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
FAILED=0

check() {
	local what=$1
	shift
	if "$@"; then
		echo "ok   ${what}"
	else
		echo "FAIL ${what}"
		FAILED=1
	fi
}

eq() { [ "$1" = "$2" ]; }
has() { [[ $1 == *"$2"* ]]; }
lacks() { [[ $1 != *"$2"* ]]; }

# tree <name> <main.go body>: a fake desktop checkout with cmd/e2eprobe/main.go.
tree() {
	mkdir -p "${T}/$1/cmd/e2eprobe"
	printf '%s\n' "$2" > "${T}/$1/cmd/e2eprobe/main.go"
}

tree old 'package main

import (
	"fmt"
	"os"
)

func main() {
	addr := "localhost:8444"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	fmt.Println(addr)
}'

tree new 'package main

import (
	"flag"
	"fmt"
)

func main() {
	enableTCP := flag.Bool("enable-tcp", false, "allow the TCP transport")
	flag.Parse()
	addr := flag.Arg(0)
	if addr == "" {
		addr = "localhost:8444"
	}
	fmt.Println(*enableTCP, addr)
}'

tree comment 'package main

import (
	"fmt"
	"os"
)

// A later version takes "enable-tcp" as a flag.
func main() {
	fmt.Println(os.Args[1]) // pass --enable-tcp later: "enable-tcp"
}'

mkdir -p "${T}/nomain/cmd/e2eprobe"

# run <dir> <addr>: the helper; sets RC, OUT and ERR.
run() {
	RC=0
	bash "${HELPER}" "$1" "$2" > "${T}/out" 2> "${T}/err" || RC=$?
	OUT=$(< "${T}/out")
	ERR=$(< "${T}/err")
}

# ---- the helper ----
run "${T}/new" localhost:8444
check "(a) new probe: the flag before the address" eq "${RC}/${OUT}" "0/--enable-tcp localhost:8444"

run "${T}/old" localhost:8444
check "(b) old probe: the address alone" eq "${RC}/${OUT}" "0/localhost:8444"
check "(b) old probe: nothing on stderr" eq "${ERR}" ""
check "(b) old probe: no flag" lacks "${OUT}" "--enable-tcp"

run "${T}/new" localhost:9000
check "(c) new probe: the address passed through" eq "${RC}/${OUT}" "0/--enable-tcp localhost:9000"
run "${T}/old" localhost:9000
check "(c) old probe: the address passed through" eq "${RC}/${OUT}" "0/localhost:9000"

run "${T}/comment" localhost:8444
check "(d) enable-tcp only in comments: no flag" eq "${RC}/${OUT}" "0/localhost:8444"

run "${T}/absent" localhost:8444
check "(e) missing directory: the address alone" eq "${RC}/${OUT}" "0/localhost:8444"
check "(e) missing directory: one stderr line" eq "$(printf '%s\n' "${ERR}" | wc -l)" 1
check "(e) missing directory: names the path" has "${ERR}" "${T}/absent/cmd/e2eprobe/main.go"

run "${T}/nomain" localhost:8444
check "(e) missing main.go: the address alone" eq "${RC}/${OUT}" "0/localhost:8444"
check "(e) missing main.go: names the path" has "${ERR}" "${T}/nomain/cmd/e2eprobe/main.go"

RC=0
bash "${HELPER}" "${T}/new" > /dev/null 2> "${T}/err" || RC=$?
check "usage: a wrong argument count exits 2" eq "${RC}" 2
check "usage: says so on stderr" has "$(< "${T}/err")" "usage:"

# ---- (f) scripts/dev-interactive.sh runs the probe only with the helper's arguments ----
DEV=$(< "${ROOT}/scripts/dev-interactive.sh")
literal_run=0
while IFS= read -r line; do
	if [[ ${line} == *xkey-e2eprobe* && ${line} == *'"localhost'* ]]; then
		literal_run=1
	fi
done <<< "${DEV}"
check "(f) dev-interactive.sh: no probe run with a literal address" eq "${literal_run}" 0
check "(f) dev-interactive.sh: the helper is called on \$GOXKMS" \
	has "${DEV}" 'scripts/e2eprobe-args.sh" "$GOXKMS" "localhost:$PORT"'
check "(f) dev-interactive.sh: the probe runs with the helper's arguments" \
	has "${DEV}" '/tmp/xkey-e2eprobe "${PROBE_ARGS[@]}"'
check "(f) dev-interactive.sh: the closing hint uses the helper's arguments" \
	has "${DEV}" 'Scripted full-flow probe : cd $GOXKMS && go run ./cmd/e2eprobe ${PROBE_ARGS[*]}'

# ---- (g) the Makefile's e2e-setup hint and lint-gates ----
MK=$(< "${ROOT}/Makefile")
recipe='' in=0 gates=''
while IFS= read -r line; do
	case ${line} in
	e2e-setup:*) in=1; continue ;;
	lint-gates:*) gates=${line%%##*} ;;
	esac
	if [ "${in}" = 1 ]; then
		if [[ ${line} != $'\t'* ]]; then
			in=0
		else
			recipe+="${line}"$'\n'
		fi
	fi
done <<< "${MK}"
probe_hint=''
while IFS= read -r line; do
	[[ ${line} != *cmd/e2eprobe* ]] || probe_hint+="${line}"$'\n'
done <<< "${recipe}"
check "(g) Makefile: e2e-setup prints a probe hint" has "${probe_hint}" "go run ./cmd/e2eprobe"
check "(g) Makefile: the probe hint calls the helper" has "${probe_hint}" "scripts/e2eprobe-args.sh"
check "(g) Makefile: lint-gates lists e2eprobe-args-test" has " ${gates#lint-gates:} " " e2eprobe-args-test "

if [ "${FAILED}" != 0 ]; then
	echo "e2eprobe-args-test: FAILED"
	exit 1
fi
echo "e2eprobe-args-test: ok"
