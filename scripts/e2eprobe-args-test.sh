#!/usr/bin/env bash
# The (f) checks match shell source text, so their strings stay unexpanded.
# shellcheck disable=SC2016
# Tests scripts/e2eprobe-args.sh, the desktop probe's arguments, offline against
# fake old and new probe sources, scripts/goxkey-layout.sh against fake go-xkey
# and go-xkms trees, and that dev-interactive.sh and e2e-setup use both; then
# runs dev-interactive.sh against a fake adb, gradlew and go, and make's
# goxkey-layout and e2e-setup, on the default checkout and a GOXKMS override.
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
	has "${DEV}" 'Scripted full-flow probe : cd $GOXKMS_Q && go run ./cmd/e2eprobe ${PROBE_ARGS[*]}'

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

# ---- (i) scripts/dev-interactive.sh run offline against fakes ----
# A copy of the app's scripts with a fake gradlew, a fake SDK adb that reports
# one device listening on :8444, and fake go and sleep on PATH: the script runs
# end to end with --no-e2e, and the fake go logs its directory and arguments.
APP="${T}/app"
mkdir -p "${APP}/scripts" "${T}/sdk/platform-tools" "${T}/bin"
cp "${ROOT}/scripts/dev-interactive.sh" "${ROOT}/scripts/goxkey-layout.sh" \
	"${ROOT}/scripts/e2eprobe-args.sh" "${APP}/scripts/"
printf '#!/bin/sh\nexit 0\n' > "${APP}/gradlew"
cat > "${T}/sdk/platform-tools/adb" << 'ADB'
#!/bin/sh
case "$*" in
devices) printf 'List of devices attached\nemulator-5554\tdevice\n' ;;
"shell wm size") echo 'Physical size: 1080x2400' ;;
*/proc/net/tcp*) echo '   0: 0100007F:20FC 00000000:0000 0A' ;;
esac
exit 0
ADB
cat > "${T}/bin/go" << 'GO'
#!/bin/sh
printf '%s|%s\n' "${PWD}" "$*" >> "${GOLOG}"
GO
printf '#!/bin/sh\nexit 0\n' > "${T}/bin/sleep"
chmod +x "${APP}/gradlew" "${T}/sdk/platform-tools/adb" "${T}/bin/go" "${T}/bin/sleep"
export GOLOG="${T}/go.log"
FAKE_PATH="${T}/bin:${PATH}"

# goxkey_tree <dir>: a fake go-xkey checkout.
goxkey_tree() {
	mkdir -p "$1/cmd/e2eprobe" "$1/cmd/xkey"
	printf 'module example.com/go-xkey\n' > "$1/go.mod"
	printf 'package main\n\nfunc main() {}\n' > "$1/cmd/e2eprobe/main.go"
	printf 'package main\n\nfunc main() {}\n' > "$1/cmd/xkey/main.go"
}

# dev <home> [NAME=VALUE...]: dev-interactive.sh --no-e2e with HOME=<home>,
# GOXKMS unset unless given; sets RC, OUT, ERR, GOCALLS and the two hints the
# script prints, PAIR_HINT and PROBE_HINT (the command after the label).
dev() {
	local home=$1 line
	shift
	RC=0
	: > "${GOLOG}"
	env -u GOXKMS -u ANDROID_HOME HOME="${home}" ANDROID_SDK_ROOT="${T}/sdk" \
		PATH="${FAKE_PATH}" "$@" bash "${APP}/scripts/dev-interactive.sh" --no-e2e \
		> "${T}/out" 2> "${T}/err" || RC=$?
	OUT=$(< "${T}/out")
	ERR=$(< "${T}/err")
	GOCALLS=$(< "${GOLOG}")
	PAIR_HINT='' PROBE_HINT=''
	while IFS= read -r line; do
		case ${line} in
		*'Real desktop pairing'*) PAIR_HINT=${line#*: } ;;
		*'Scripted full-flow probe'*) PROBE_HINT=${line#*: } ;;
		esac
	done <<< "${OUT}"
}

# paste <command>: runs a printed hint as a developer pasting it would, from
# another directory; prints what the fake go logged.
paste_hint() {
	: > "${GOLOG}"
	(cd "${T}" && PATH="${FAKE_PATH}" bash -c "$1") > /dev/null 2>&1 || true
	cat "${GOLOG}"
}

# An exported GOXKMS override whose path holds spaces.
SPACED="${T}/Work Trees/go-xkey"
goxkey_tree "${SPACED}"
mkdir -p "${T}/home-empty"
dev "${T}/home-empty" GOXKMS="${SPACED}"
check "(i) dev-interactive.sh, GOXKMS with spaces: runs" eq "${RC}" 0
check "(i) dev-interactive.sh, GOXKMS with spaces: the probe builds in GOXKMS" \
	eq "${GOCALLS}" "${SPACED}|build -o /tmp/xkey-e2eprobe ./cmd/e2eprobe"
check "(i) dev-interactive.sh, GOXKMS with spaces: the pairing hint escapes the path" \
	eq "${PAIR_HINT}" "cd $(printf '%q' "${SPACED}") && go run ./cmd/xkey device pair"
check "(i) dev-interactive.sh, GOXKMS with spaces: the pasted pairing hint runs ./cmd/xkey in GOXKMS" \
	eq "$(paste_hint "${PAIR_HINT}")" "${SPACED}|run ./cmd/xkey device pair"
check "(i) dev-interactive.sh, GOXKMS with spaces: the pasted probe hint runs the probe in GOXKMS" \
	eq "$(paste_hint "${PROBE_HINT}")" "${SPACED}|run ./cmd/e2eprobe localhost:8444"

# No GOXKMS: the default checkout, ~/sources/go-xkey.
DEFAULT="${T}/home/sources/go-xkey"
goxkey_tree "${DEFAULT}"
dev "${T}/home"
check "(i) dev-interactive.sh, default checkout: runs" eq "${RC}" 0
check "(i) dev-interactive.sh, default checkout: the probe builds in ~/sources/go-xkey" \
	eq "${GOCALLS}" "${DEFAULT}|build -o /tmp/xkey-e2eprobe ./cmd/e2eprobe"
check "(i) dev-interactive.sh, default checkout: the pairing hint runs ./cmd/xkey there" \
	eq "${PAIR_HINT}" "cd ${DEFAULT} && go run ./cmd/xkey device pair"
check "(i) dev-interactive.sh, default checkout: the pasted pairing hint runs in it" \
	eq "$(paste_hint "${PAIR_HINT}")" "${DEFAULT}|run ./cmd/xkey device pair"

# No GOXKMS and no default checkout: the layout check stops it before any build.
dev "${T}/home-empty"
check "(i) dev-interactive.sh, no default checkout: fails" eq "${RC}" 1
check "(i) dev-interactive.sh, no default checkout: names the default path" \
	has "${ERR}" "${T}/home-empty/sources/go-xkey/go.mod is missing"
check "(i) dev-interactive.sh, no default checkout: builds nothing" eq "${GOCALLS}" ""

# ---- (j) the Makefile's goxkey-layout and e2e-setup hint, run offline ----
# mk <home> [NAME=VALUE...] -- <make args>: make in ROOT with HOME=<home> and
# GOXKMS unset unless given; sets RC, OUT and ERR.
mk() {
	local home=$1
	shift
	local envs=()
	while [ "$1" != -- ]; do
		envs+=("$1")
		shift
	done
	shift
	RC=0
	env -u GOXKMS -u MAKEFLAGS -u MAKELEVEL HOME="${home}" "${envs[@]}" \
		make --no-print-directory -s -C "${ROOT}" "$@" > "${T}/out" 2> "${T}/err" || RC=$?
	OUT=$(< "${T}/out")
	ERR=$(< "${T}/err")
}
mk "${T}/home" -- goxkey-layout
check "(j) make goxkey-layout, default checkout: passes" eq "${RC}" 0
mk "${T}/home-empty" -- goxkey-layout
check "(j) make goxkey-layout, no default checkout: fails" eq "$((RC != 0))" 1
check "(j) make goxkey-layout, no default checkout: names the default path" \
	has "${ERR}" "${T}/home-empty/sources/go-xkey/go.mod is missing"
mk "${T}/home-empty" GOXKMS="${SPACED}" -- goxkey-layout
check "(j) make goxkey-layout, exported GOXKMS: passes" eq "${RC}" 0
mk "${T}/home" GOXKMS="${T}/emptydir" -- goxkey-layout
check "(j) make goxkey-layout, exported GOXKMS: checks it, not the default" \
	has "${ERR}" "${T}/emptydir/go.mod is missing"

mk "${T}/home" -- -n e2e-setup
check "(j) make e2e-setup, default checkout: the probe hint cds to ~/sources/go-xkey" \
	has "${OUT}" "cd ${DEFAULT} && go run ./cmd/e2eprobe"
mk "${T}/home" GOXKMS="${T}/goxkey" -- -n e2e-setup
check "(j) make e2e-setup, exported GOXKMS: the probe hint cds to it" \
	has "${OUT}" "cd ${T}/goxkey && go run ./cmd/e2eprobe"
check "(j) make e2e-setup, exported GOXKMS: the helper reads it" \
	has "${OUT}" "scripts/e2eprobe-args.sh ${T}/goxkey localhost:8444"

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
