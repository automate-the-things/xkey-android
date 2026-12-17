#!/usr/bin/env bash
# The (f) checks match shell source text, so their strings stay unexpanded.
# shellcheck disable=SC2016
# Tests scripts/e2eprobe-args.sh, the desktop probe's arguments, offline against
# fake old and new probe sources, scripts/goxkey-layout.sh against fake go-xkey
# and go-xkms trees, and that dev-interactive.sh and e2e-setup use both.
# `make e2eprobe-args-test`.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="${ROOT}/scripts/e2eprobe-args.sh"
T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
FAILED=0
CHECKS=0

check() {
	local what=$1
	shift
	CHECKS=$((CHECKS + 1))
	if "$@"; then
		echo "ok   ${what}"
	else
		echo "FAIL ${what}"
		FAILED=$((FAILED + 1))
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

# ---- (h) scripts/goxkey-layout.sh, the go-xkey layout check ----
LAYOUT="${ROOT}/scripts/goxkey-layout.sh"
# layout <dir>: the check; sets RC and ERR.
layout() {
	RC=0
	bash "${LAYOUT}" "$@" > "${T}/out" 2> "${T}/err" || RC=$?
	ERR=$(< "${T}/err")
}

# A fake go-xkey checkout: go.mod and the two commands the scripts build.
mkdir -p "${T}/goxkey/cmd/e2eprobe" "${T}/goxkey/cmd/xkey"
printf 'module example.com/go-xkey\n' > "${T}/goxkey/go.mod"
printf 'package main\n\nfunc main() {}\n' > "${T}/goxkey/cmd/e2eprobe/main.go"
printf 'package main\n\nfunc main() {}\n' > "${T}/goxkey/cmd/xkey/main.go"
layout "${T}/goxkey"
check "(h) go-xkey layout: passes" eq "${RC}" 0
check "(h) go-xkey layout: nothing on stderr" eq "${ERR}" ""
check "(h) go-xkey layout: nothing on stdout" eq "$(< "${T}/out")" ""

# The old go-xkms shape: the probe under xkey/, nothing at the root.
mkdir -p "${T}/goxkms/xkey/cmd/e2eprobe"
printf 'package main\n\nfunc main() {}\n' > "${T}/goxkms/xkey/cmd/e2eprobe/main.go"
layout "${T}/goxkms"
check "(h) old go-xkms layout: fails" eq "${RC}" 1
check "(h) old go-xkms layout: names GOXKMS" has "${ERR}" "GOXKMS=${T}/goxkms "
check "(h) old go-xkms layout: names the missing path" has "${ERR}" "${T}/goxkms/go.mod is missing"
check "(h) old go-xkms layout: says to set GOXKMS or clone go-xkey" \
	has "${ERR}" "set GOXKMS to a go-xkey checkout, or clone go-xkey to ~/sources/go-xkey"

mkdir -p "${T}/emptydir"
layout "${T}/emptydir"
check "(h) empty dir: fails" eq "${RC}" 1
check "(h) empty dir: names the missing path" has "${ERR}" "${T}/emptydir/go.mod is missing"
check "(h) empty dir: says to set GOXKMS or clone go-xkey" has "${ERR}" "clone go-xkey to ~/sources/go-xkey"

layout "${T}/absent"
check "(h) missing dir: fails" eq "${RC}" 1
check "(h) missing dir: names the missing path" has "${ERR}" "${T}/absent/go.mod is missing"

# Each required path on its own: the pairing command's cmd/xkey too.
mkdir -p "${T}/noxkey/cmd/e2eprobe"
printf 'module example.com/go-xkey\n' > "${T}/noxkey/go.mod"
layout "${T}/noxkey"
check "(h) no cmd/xkey: fails" eq "${RC}" 1
check "(h) no cmd/xkey: names the missing path" has "${ERR}" "${T}/noxkey/cmd/xkey is missing"
mkdir -p "${T}/noprobe/cmd/xkey"
printf 'module example.com/go-xkey\n' > "${T}/noprobe/go.mod"
layout "${T}/noprobe"
check "(h) no cmd/e2eprobe: fails" eq "${RC}" 1
check "(h) no cmd/e2eprobe: names the missing path" has "${ERR}" "${T}/noprobe/cmd/e2eprobe is missing"

layout
check "(h) usage: no argument exits 2" eq "${RC}" 2
check "(h) usage: says so on stderr" has "${ERR}" "usage:"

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

n=0 layout_at=0 build_at=0 go_cmds='' outside=''
go_pkg_re='go (build|run) [^.]*(\./[^ )]*)'
while IFS= read -r line; do
	n=$((n + 1))
	[[ ${line} != *'scripts/goxkey-layout.sh" "$GOXKMS"'* || ${layout_at} != 0 ]] || layout_at=${n}
	[[ ${line} != *'go build -o /tmp/xkey-e2eprobe ./cmd/e2eprobe'* ]] || build_at=${n}
	# Every Go command run from $GOXKMS: its package path is one the check requires.
	if [[ ${line} == *'$GOXKMS'* && ${line} =~ ${go_pkg_re} ]]; then
		go_cmds+="${BASH_REMATCH[2]} "
		case ${BASH_REMATCH[2]} in
		./cmd/e2eprobe | ./cmd/xkey) ;;
		*) outside+="${BASH_REMATCH[2]} " ;;
		esac
	fi
done <<< "${DEV}"
check "(f) dev-interactive.sh: checks the go-xkey layout of \$GOXKMS" eq "$((layout_at > 0))" 1
check "(f) dev-interactive.sh: the layout check comes before the probe build" \
	eq "$((layout_at > 0 && build_at > layout_at))" 1
check "(f) dev-interactive.sh: the pairing command runs ./cmd/xkey" has "${go_cmds}" "./cmd/xkey "
check "(f) dev-interactive.sh: every Go command builds a path the check requires" eq "${outside}" ""

# ---- (g) the Makefile's e2e-setup hint and lint-gates ----
MK=$(< "${ROOT}/Makefile")
recipe='' in=0 gates='' setup_deps='' usb_deps='' layout_recipe='' in_layout=0
while IFS= read -r line; do
	if [ "${in_layout}" = 1 ]; then
		if [[ ${line} == $'\t'* ]]; then layout_recipe+="${line}"$'\n'; else in_layout=0; fi
	fi
	case ${line} in
	goxkey-layout:*) in_layout=1 ;;
	e2e-setup-usb:*) usb_deps=${line%%##*} ;;
	e2e-setup:*) setup_deps=${line%%##*} in=1; continue ;;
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
check "(g) Makefile: e2e-setup checks the go-xkey layout before install" \
	has "${setup_deps}" "e2e-setup: goxkey-layout install"
check "(g) Makefile: e2e-setup-usb checks the go-xkey layout before install" \
	has "${usb_deps}" "e2e-setup-usb: goxkey-layout install"
check "(g) Makefile: goxkey-layout runs the check on \$(GOXKMS)" \
	has "${layout_recipe}" './scripts/goxkey-layout.sh "$(GOXKMS)"'
check "(g) Makefile: lint-gates lists e2eprobe-args-test" has " ${gates#lint-gates:} " " e2eprobe-args-test "

if [ "${FAILED}" != 0 ]; then
	echo "e2eprobe-args-test: FAILED (${FAILED} of ${CHECKS} checks)"
	exit 1
fi
echo "e2eprobe-args-test: ok (${CHECKS} checks)"
