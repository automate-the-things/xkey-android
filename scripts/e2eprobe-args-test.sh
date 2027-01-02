#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The (f) checks match shell source text, so their strings stay unexpanded.
# shellcheck disable=SC2016
# Tests scripts/e2eprobe-args.sh, the desktop probe's arguments, offline against
# fake old and new probe sources, scripts/goxkey-layout.sh against fake go-xkey
# and go-xkms trees, and that dev-interactive.sh and e2e-setup use both; then
# runs dev-interactive.sh against a fake adb, gradlew and go, and make's
# goxkey-layout and e2e-setup, on the default checkout (the one next to the
# repository) and a GOXKEY_DIR override;
# then (k) the setup targets against a stubbed Gradle and adb: under -j an
# invalid checkout stops them before either runs, a checkout path holding a
# quote or $(...) is data, and e2e-device(-usb) need no checkout; then (p)
# webauthn-backend.sh's go-xkms checkout, GOXKMS_DIR, also through
# `make webauthn-test`, and (q) that `make help`
# lists every target with a description.
# `make e2eprobe-args-test`.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HELPER="${ROOT}/scripts/e2eprobe-args.sh"
T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
# The scripts under test cd -P and log the physical working directory; a
# TMPDIR reached through a symlink would leave that link in T and every path
# assertion would compare two spellings of one directory. Use T's physical
# path throughout.
T=$(cd -P "${T}" && pwd)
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

# The released desktop's spelling: the flag's name is a constant of another package.
CONST_MAIN='package main

import (
	"flag"
	"fmt"
	"os"

	"example.com/go-xkey/internal/tcpoptin"
)

func main() {
	fs := flag.NewFlagSet("e2eprobe", flag.ExitOnError)
	enableTCP := fs.Bool(tcpoptin.FlagName, false, "allow the TCP transport")
	_ = fs.Parse(os.Args[1:])
	fmt.Println(*enableTCP, fs.Arg(0))
}'

# optin <name> <tcpoptin.go body>: adds internal/tcpoptin/tcpoptin.go to a tree.
optin() {
	mkdir -p "${T}/$1/internal/tcpoptin"
	printf '%s\n' "$2" > "${T}/$1/internal/tcpoptin/tcpoptin.go"
}

OPTIN='// Package tcpoptin holds the TCP opt-in.
package tcpoptin

// FlagName is the flag that allows TCP.
const FlagName = "enable-tcp"'

tree const "${CONST_MAIN}"
optin const "${OPTIN}"

tree constgroup "${CONST_MAIN}"
optin constgroup 'package tcpoptin

const (
	EnvName         = "EXAMPLE_ENABLE_TCP"
	FlagName string = "enable-tcp" // the flag
)'

# The constant is defined, but main.go names it only in comments.
tree constcomment 'package main

import (
	"fmt"
	"os"
)

// A later version registers tcpoptin.FlagName.
/*
	fs.Bool(tcpoptin.FlagName, false, "")
	fs.Bool("enable-tcp", false, "")
*/
func main() {
	/* tcpoptin.FlagName */
	fmt.Println(os.Args[1]) // tcpoptin.FlagName
}'
optin constcomment "${OPTIN}"

# main.go uses another constant whose name starts the same.
tree constother "${CONST_MAIN//tcpoptin.FlagName/tcpoptin.FlagNameOld}"
optin constother "${OPTIN}"

tree constnofile "${CONST_MAIN}"

tree constvalue "${CONST_MAIN}"
optin constvalue 'package tcpoptin

// FlagName was "enable-tcp"; const FlagName = "enable-tcp"
/*
const FlagName = "enable-tcp"
*/
const FlagName = "allow-tcp"

const OldFlagName = "enable-tcp"'

# probe <name> <statements>: a desktop checkout whose main has these statements.
probe() {
	tree "$1" "package main

func main() {
$2
}"
}

# A comment after a literal is still a comment.
probe strblock '	x := "a" /* "enable-tcp" */'
probe strblocklater '	x := "a" /* opened here
	flag.Bool("enable-tcp", false, "")
	*/'
probe strescape '	x := "a\"" /* "enable-tcp" */'
probe strrune "	x := '\"' /* \"enable-tcp\" */"
probe strraw '	x := `a\` /* "enable-tcp" */'
# The flag's name inside a multi-line string defines nothing.
probe rawlines '	usage := `the flag is
	"enable-tcp"
	`'
tree stroptin "${CONST_MAIN}"
optin stroptin 'package tcpoptin

const EnvName = "EXAMPLE" /*
const FlagName = "enable-tcp"
*/'

# A comment marker inside a literal starts no comment.
probe slashstar '	p := "/*"
	flag.Bool("enable-tcp", false, "")'
probe rawslashstar '	p := `paths:
	/*`
	flag.Bool("enable-tcp", false, "")'
probe slashslash '	u := "http://host"; flag.Bool("enable-tcp", false, "")'
probe rawclose '	p := `a
	//` + "b"; flag.Bool("enable-tcp", false, "")'

# Only a whole literal is the flag's name, and the constant counts only as code.
HELP='	usage := `See https://example.org for "enable-tcp" support`'
probe rawhelp "${HELP}"
probe escquoted '	usage := "say \"enable-tcp\" here"'
tree strconst "${CONST_MAIN//tcpoptin.FlagName, false/\"see tcpoptin.FlagName\", false}"
optin strconst "${OPTIN}"
tree rawvalue "${CONST_MAIN}"
optin rawvalue 'package tcpoptin

const FlagName = `the flag is "enable-tcp"`'
probe helpthenflag "${HELP}
	flag.Bool(\"enable-tcp\", false, usage)"
probe helpsameline "${HELP}"'; flag.Bool("enable-tcp", false, usage)'
probe rawflag '	flag.Bool(`enable-tcp`, false, "")'
tree rawconst "${CONST_MAIN}"
optin rawconst 'package tcpoptin

const FlagName = `enable-tcp`'

# Only the name argument of a flag registration defines the flag. alone and
# flagged add a probe to the list of those that get the address alone, or the
# flag before it; the (o) checks run both lists.
PROBE_ALONE=()
PROBE_FLAG=()
alone() {
	probe "$1" "$2"
	PROBE_ALONE+=("$1")
}
flagged() {
	probe "$1" "$2"
	PROBE_FLAG+=("$1")
}

# The literal is another argument of a registration, or of another call.
alone usageraw '	flag.Bool("allow-tcp", false, `enable-tcp`)'
alone usagequoted '	flag.Bool("allow-tcp", false, "enable-tcp")'
alone defaultvalue '	flag.String("mode", "enable-tcp", "")'
alone usageboolvar '	fs.BoolVar(&x, "allow-tcp", false, "enable-tcp")'
alone usageboolp '	pflag.BoolP("allow-tcp", "t", false, "enable-tcp")'
alone usageboolvarp '	pflag.BoolVarP(&x, "allow-tcp", "t", false, "enable-tcp")'
alone usagevar '	flag.Var(&x, "allow-tcp", "enable-tcp")'
alone usageoptin '	flag.Bool("allow-tcp", false, tcpoptin.FlagName)'
optin usageoptin "${OPTIN}"
alone unusedconst '	const name = "enable-tcp"
	flag.Bool("allow-tcp", false, name)'
alone slogbool '	slog.Bool("enable-tcp", v)'
alone lookup '	fs.Lookup("enable-tcp")'
alone stringflag '	flag.String("enable-tcp", "", "")'
# The name argument is not one of the accepted forms.
alone nameexpr '	flag.Bool("enable-tcp" + suffix, false, "")'
alone ownhelper '	addBool("enable-tcp", false, "")
	fs.MyBool("enable-tcp", false, "")'
alone otherident '	name := "enable-tcp"
	flag.Bool(name2, false, name)'
alone assigned '	name = "enable-tcp"
	flag.Bool(name, false, "")'
# The blank identifier names no flag, whatever its value.
alone blankconst '	const _ = "enable-tcp"
	flag.Bool("allow-tcp", false, "")'

flagged regbool '	flag.Bool("enable-tcp", false, "")'
flagged regboolp '	pflag.BoolP("enable-tcp", "t", false, "")'
flagged regboolfunc '	flag.BoolFunc("enable-tcp", "", func(string) error { return nil })'
flagged regboolfuncp '	pflag.BoolFuncP("enable-tcp", "t", "", func(string) error { return nil })'
flagged regboolvar '	flag.BoolVar(&x, "enable-tcp", false, "")'
flagged regboolvarp '	pflag.BoolVarP(&x, "enable-tcp", "t", false, "")'
flagged regvar '	flag.Var(&x, "enable-tcp", "")'
flagged regvarp '	pflag.VarP(&x, "enable-tcp", "t", "")'
flagged regraw '	flag.BoolVar(&x, `enable-tcp`, false, "")'
flagged reglines '	fs.BoolVar(
		&x, // where it goes, "first"
		"enable-tcp", /* the name, (whole) */
		false,
		"allow TCP (not USB), as in f(a, b",
	)'
flagged regnested '	fs.BoolVar(ptr(m[key(a, b)], T{1, 2}), "enable-tcp", false, "")'
flagged reginner '	use(1, flag.Bool("enable-tcp", false, ""))'
flagged regcobra '	cmd.Flags().BoolVarP(&x, "enable-tcp", "t", false, "")'
flagged regdot '	x := Bool("enable-tcp", false, "")'
flagged regoptin '	fs.BoolVar(&x, tcpoptin.FlagName, false, "")'
optin regoptin "${OPTIN}"
flagged regconst '	const name = "enable-tcp"
	flag.Bool(name, false, "")'
flagged regconsttyped '	const name string = "enable-tcp"
	flag.Bool(name, false, "")'
flagged regconstgroup '	const (
		other = "allow-tcp"
		name  = "enable-tcp" // the flag
	)
	flag.Bool(name, false, "")'
flagged regvardecl '	var name = "enable-tcp"
	flag.Bool(name, false, "")'
flagged regvartyped '	var name string = "enable-tcp"
	flag.Bool(name, false, "")'
flagged regshort '	name := "enable-tcp"
	flag.Bool(name, false, "")'
flagged regshortsameline '	name := `enable-tcp`; flag.Bool(name, false, "")'
flagged regafterhelp '	flag.Bool("allow-tcp", false, "enable-tcp")
	flag.Bool("enable-tcp", false, "")'
# A package constant may stand after its use.
tree regconstlater 'package main

func main() {
	flag.Bool(flagName, false, "")
}

const flagName = "enable-tcp"'
PROBE_FLAG+=(regconstlater)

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

for name in const constgroup; do
	run "${T}/${name}" localhost:9000
	check "(l) ${name}: the flag before the address" eq "${RC}/${OUT}" "0/--enable-tcp localhost:9000"
	check "(l) ${name}: nothing on stderr" eq "${ERR}" ""
done
for name in constcomment constother; do
	run "${T}/${name}" localhost:8444
	check "(l) ${name}: the address alone" eq "${RC}/${OUT}" "0/localhost:8444"
	check "(l) ${name}: nothing on stderr" eq "${ERR}" ""
done
for name in constnofile constvalue; do
	run "${T}/${name}" localhost:8444
	check "(l) ${name}: the address alone" eq "${RC}/${OUT}" "0/localhost:8444"
	check "(l) ${name}: one stderr line" eq "$(printf '%s\n' "${ERR}" | wc -l)" 1
	check "(l) ${name}: names the constant's file" has "${ERR}" "${T}/${name}/internal/tcpoptin/tcpoptin.go"
done

for name in strblock strblocklater strescape strrune strraw rawlines stroptin; do
	run "${T}/${name}" localhost:8444
	check "(m) ${name}: the address alone" eq "${RC}/${OUT}" "0/localhost:8444"
done
for name in slashstar rawslashstar slashslash rawclose; do
	run "${T}/${name}" localhost:8444
	check "(m) ${name}: the flag before the address" eq "${RC}/${OUT}" "0/--enable-tcp localhost:8444"
done

for name in rawhelp escquoted strconst rawvalue; do
	run "${T}/${name}" localhost:8444
	check "(n) ${name}: the address alone" eq "${RC}/${OUT}" "0/localhost:8444"
done
for name in helpthenflag helpsameline rawflag rawconst; do
	run "${T}/${name}" localhost:8444
	check "(n) ${name}: the flag before the address" eq "${RC}/${OUT}" "0/--enable-tcp localhost:8444"
done

for name in "${PROBE_ALONE[@]}"; do
	run "${T}/${name}" localhost:8444
	check "(o) ${name}: the address alone" eq "${RC}/${OUT}" "0/localhost:8444"
	check "(o) ${name}: nothing on stderr" eq "${ERR}" ""
done
for name in "${PROBE_FLAG[@]}"; do
	run "${T}/${name}" localhost:8444
	check "(o) ${name}: the flag before the address" eq "${RC}/${OUT}" "0/--enable-tcp localhost:8444"
	check "(o) ${name}: nothing on stderr" eq "${ERR}" ""
done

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
check "(h) old go-xkms layout: names GOXKEY_DIR" has "${ERR}" "GOXKEY_DIR=${T}/goxkms "
check "(h) old go-xkms layout: names the missing path" has "${ERR}" "${T}/goxkms/go.mod is missing"
check "(h) old go-xkms layout: says to set GOXKEY_DIR or clone go-xkey" \
	has "${ERR}" "set GOXKEY_DIR to a go-xkey checkout, or clone go-xkey next to this repository"

mkdir -p "${T}/emptydir"
layout "${T}/emptydir"
check "(h) empty dir: fails" eq "${RC}" 1
check "(h) empty dir: names the missing path" has "${ERR}" "${T}/emptydir/go.mod is missing"
check "(h) empty dir: says to set GOXKEY_DIR or clone go-xkey" has "${ERR}" "clone go-xkey next to this repository"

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
check "(f) dev-interactive.sh: the helper is called on \$GOXKEY_DIR" \
	has "${DEV}" 'scripts/e2eprobe-args.sh" "$GOXKEY_DIR" "localhost:$PORT"'
check "(f) dev-interactive.sh: the probe runs with the helper's arguments" \
	has "${DEV}" '/tmp/xkey-e2eprobe "${PROBE_ARGS[@]}"'
check "(f) dev-interactive.sh: the closing hint uses the helper's arguments" \
	has "${DEV}" 'Scripted full-flow probe : cd -P $goxkey_q && go run ./cmd/e2eprobe ${PROBE_ARGS[*]}'

n=0 layout_at=0 build_at=0 go_cmds='' outside=''
go_pkg_re='go (build|run) [^.]*(\./[^ )]*)'
while IFS= read -r line; do
	n=$((n + 1))
	[[ ${line} != *'scripts/goxkey-layout.sh" "$GOXKEY_DIR"'* || ${layout_at} != 0 ]] || layout_at=${n}
	[[ ${line} != *'go build -o /tmp/xkey-e2eprobe ./cmd/e2eprobe'* ]] || build_at=${n}
	# Every Go command run from $GOXKEY_DIR (as $goxkey_abs, or $goxkey_q in the
	# hints): its package path is one the check requires.
	if [[ ${line} == *'$goxkey_'* && ${line} =~ ${go_pkg_re} ]]; then
		go_cmds+="${BASH_REMATCH[2]} "
		case ${BASH_REMATCH[2]} in
		./cmd/e2eprobe | ./cmd/xkey) ;;
		*) outside+="${BASH_REMATCH[2]} " ;;
		esac
	fi
done <<< "${DEV}"
check "(f) dev-interactive.sh: checks the go-xkey layout of \$GOXKEY_DIR" eq "$((layout_at > 0))" 1
check "(f) dev-interactive.sh: the layout check comes before the probe build" \
	eq "$((layout_at > 0 && build_at > layout_at))" 1
check "(f) dev-interactive.sh: the pairing command runs ./cmd/xkey" has "${go_cmds}" "./cmd/xkey "
check "(f) dev-interactive.sh: every Go command builds a path the check requires" eq "${outside}" ""

# ---- (i) scripts/dev-interactive.sh run offline against fakes ----
# A copy of the app's scripts with a fake gradlew, a fake SDK adb that reports
# one device listening on :8444, and fake go and sleep on PATH: the script runs
# end to end with --no-e2e, and the fake go logs its directory and arguments.
# APP has no go-xkey or go-xkms next to it; WITH_APP has both.
APP="${T}/alone/xkey-android"
WITH_APP="${T}/Side By Side/xkey-android"
mkdir -p "${T}/sdk/platform-tools" "${T}/bin"
for app in "${APP}" "${WITH_APP}"; do
	mkdir -p "${app}/scripts"
	cp "${ROOT}/scripts/"*.sh "${app}/scripts/"
	cp "${ROOT}/Makefile" "${app}/"
	printf '#!/bin/sh\nexit 0\n' > "${app}/gradlew"
	chmod +x "${app}/gradlew"
done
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
chmod +x "${T}/sdk/platform-tools/adb" "${T}/bin/go" "${T}/bin/sleep"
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
# GOXKEY_DIR unset unless given; sets RC, OUT, ERR, GOCALLS and the two hints the
# script prints, PAIR_HINT and PROBE_HINT (the command after the label).
dev() {
	local home=$1 line
	shift
	RC=0
	: > "${GOLOG}"
	env -u GOXKEY_DIR -u ANDROID_HOME HOME="${home}" ANDROID_SDK_ROOT="${T}/sdk" \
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

# An exported GOXKEY_DIR override whose path holds spaces.
SPACED="${T}/Work Trees/go-xkey"
goxkey_tree "${SPACED}"
mkdir -p "${T}/home-empty"
dev "${T}/home-empty" GOXKEY_DIR="${SPACED}"
check "(i) dev-interactive.sh, GOXKEY_DIR with spaces: runs" eq "${RC}" 0
check "(i) dev-interactive.sh, GOXKEY_DIR with spaces: the probe builds in GOXKEY_DIR" \
	eq "${GOCALLS}" "${SPACED}|build -o /tmp/xkey-e2eprobe ./cmd/e2eprobe"
check "(i) dev-interactive.sh, GOXKEY_DIR with spaces: the pairing hint escapes the path" \
	eq "${PAIR_HINT}" "cd -P $(printf '%q' "${SPACED}") && go run ./cmd/xkey device pair"
check "(i) dev-interactive.sh, GOXKEY_DIR with spaces: the pasted pairing hint runs ./cmd/xkey in GOXKEY_DIR" \
	eq "$(paste_hint "${PAIR_HINT}")" "${SPACED}|run ./cmd/xkey device pair"
check "(i) dev-interactive.sh, GOXKEY_DIR with spaces: the pasted probe hint runs the probe in GOXKEY_DIR" \
	eq "$(paste_hint "${PROBE_HINT}")" "${SPACED}|run ./cmd/e2eprobe localhost:8444"

# No GOXKEY_DIR: the default checkout, go-xkey next to the repository.
DEFAULT="${WITH_APP%/*}/go-xkey"
DEFAULT_ARG="${WITH_APP}/../go-xkey"
goxkey_tree "${DEFAULT}"
# A checkout under the home directory is no default.
goxkey_tree "${T}/home/sources/go-xkey"
mkdir -p "${T}/home/sources/go-xkms/examples/webauthn/server"
APP="${WITH_APP}" dev "${T}/home-empty"
check "(i) dev-interactive.sh, default checkout: runs" eq "${RC}" 0
check "(i) dev-interactive.sh, default checkout: the probe builds in ../go-xkey" \
	eq "${GOCALLS}" "${DEFAULT}|build -o /tmp/xkey-e2eprobe ./cmd/e2eprobe"
check "(i) dev-interactive.sh, default checkout: the pairing hint runs ./cmd/xkey there" \
	eq "${PAIR_HINT}" "cd -P $(printf '%q' "${DEFAULT_ARG}") && go run ./cmd/xkey device pair"
check "(i) dev-interactive.sh, default checkout: the pasted pairing hint runs in it" \
	eq "$(paste_hint "${PAIR_HINT}")" "${DEFAULT}|run ./cmd/xkey device pair"

# The default follows the script's place, not the caller's: started by a
# relative path from a directory with another go-xkey next to it, and with a
# CDPATH that holds a tree of the same relative name.
CALLER="${T}/Side By Side/caller/dir"
mkdir -p "${CALLER}" "${T}/cdpath/a/b/xkey-android/scripts"
goxkey_tree "${T}/Side By Side/caller/go-xkey"
goxkey_tree "${T}/cdpath/a/b/go-xkey"
mkdir -p "${T}/Side By Side/caller/go-xkms/examples/webauthn/server" \
	"${T}/cdpath/a/b/go-xkms/examples/webauthn/server"
cd "${CALLER}"
APP=../../xkey-android dev "${T}/home"
check "(i) dev-interactive.sh, default checkout, another directory: the probe builds in ../go-xkey of the repository" \
	eq "${RC}/${GOCALLS}" "0/${DEFAULT}|build -o /tmp/xkey-e2eprobe ./cmd/e2eprobe"
cd "${WITH_APP%/*}"
APP=xkey-android dev "${T}/home" CDPATH="${T}/cdpath/a/b"
check "(i) dev-interactive.sh, default checkout, CDPATH set: the probe builds in ../go-xkey of the repository" \
	eq "${RC}/${GOCALLS}" "0/${DEFAULT}|build -o /tmp/xkey-e2eprobe ./cmd/e2eprobe"
cd "${ROOT}"

# No GOXKEY_DIR and no default checkout: the layout check stops it before any
# build, also when the home directory has a checkout.
dev "${T}/home"
check "(i) dev-interactive.sh, no default checkout: fails" eq "${RC}" 1
check "(i) dev-interactive.sh, no default checkout: names the variable" \
	has "${ERR}" "GOXKEY_DIR=${APP}/../go-xkey is not a go-xkey checkout"
check "(i) dev-interactive.sh, no default checkout: names the default path" \
	has "${ERR}" "${APP}/../go-xkey/go.mod is missing"
check "(i) dev-interactive.sh, no default checkout: builds nothing" eq "${GOCALLS}" ""

# A relative GOXKEY_DIR through a symlink followed by '..', run from a work
# directory: the check and the helper resolve link/.. through the filesystem,
# so the build and both pasted hints must run in that tree, not in the
# checkout beside 'link' that a logical cd would reach. All of it is under T.
DEV_W="${T}/devrel/work"
goxkey_tree "${DEV_W}/go-xkey"
goxkey_tree "${T}/devrel/elsewhere/go-xkey"
mkdir -p "${T}/devrel/elsewhere/sub"
ln -s "${T}/devrel/elsewhere/sub" "${DEV_W}/link"
DEV_CHECKED="$(cd -P "${T}" && pwd)/devrel/elsewhere/go-xkey"
cd "${DEV_W}"
dev "${T}/home-empty" GOXKEY_DIR=link/../go-xkey
cd - > /dev/null
check "(i) dev-interactive.sh, GOXKEY_DIR link/../go-xkey: runs" eq "${RC}" 0
check "(i) dev-interactive.sh, GOXKEY_DIR link/../go-xkey: the probe builds in the checked tree" \
	eq "${GOCALLS}" "${DEV_CHECKED}|build -o /tmp/xkey-e2eprobe ./cmd/e2eprobe"
check "(i) dev-interactive.sh, GOXKEY_DIR link/../go-xkey: the pasted pairing hint runs in the checked tree" \
	eq "$(paste_hint "${PAIR_HINT}")" "${DEV_CHECKED}|run ./cmd/xkey device pair"
check "(i) dev-interactive.sh, GOXKEY_DIR link/../go-xkey: the pasted probe hint runs in the checked tree" \
	eq "$(paste_hint "${PROBE_HINT}")" "${DEV_CHECKED}|run ./cmd/e2eprobe localhost:8444"

# ---- (j) the Makefile's goxkey-layout and e2e-setup hint, run offline ----
# mk <home> [NAME=VALUE...] -- <make args>: make in ROOT with HOME=<home> and
# GOXKEY_DIR unset unless given; sets RC, OUT and ERR.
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
	env -u GOXKEY_DIR -u MAKEFLAGS -u MAKELEVEL HOME="${home}" "${envs[@]}" \
		make --no-print-directory -s -C "${ROOT}" "$@" > "${T}/out" 2> "${T}/err" || RC=$?
	OUT=$(< "${T}/out")
	ERR=$(< "${T}/err")
}
ROOT="${WITH_APP}" mk "${T}/home-empty" -- goxkey-layout
check "(j) make goxkey-layout, default checkout: passes" eq "${RC}" 0
cd "${CALLER}"
ROOT=../../xkey-android mk "${T}/home" -- goxkey-layout
check "(j) make goxkey-layout, default checkout, another directory: passes" eq "${RC}" 0
ROOT="${APP}" mk "${T}/home" -- goxkey-layout
check "(j) make goxkey-layout, no default checkout, another directory: names the repository's ../go-xkey" \
	has "${ERR}" "${APP}/../go-xkey/go.mod is missing"
cd "${ROOT}"
ROOT="${APP}" mk "${T}/home" -- goxkey-layout
check "(j) make goxkey-layout, no default checkout: fails" eq "$((RC != 0))" 1
check "(j) make goxkey-layout, no default checkout: names the variable" \
	has "${ERR}" "GOXKEY_DIR=${APP}/../go-xkey is not a go-xkey checkout"
check "(j) make goxkey-layout, no default checkout: names the default path" \
	has "${ERR}" "${APP}/../go-xkey/go.mod is missing"
mk "${T}/home-empty" GOXKEY_DIR="${SPACED}" -- goxkey-layout
check "(j) make goxkey-layout, exported GOXKEY_DIR: passes" eq "${RC}" 0
ROOT="${WITH_APP}" mk "${T}/home" GOXKEY_DIR="${T}/emptydir" -- goxkey-layout
check "(j) make goxkey-layout, exported GOXKEY_DIR: checks it, not the default" \
	has "${ERR}" "${T}/emptydir/go.mod is missing"

# Stubbed Gradle and adb: each call appends a line to ${CALLS}; adb lists one
# ready device. A setup target runs for real against them, offline.
STUB="${T}/stub"
CALLS="${T}/calls"
mkdir -p "${STUB}"
printf '#!/usr/bin/env bash\necho "gradle $*" >> "%s"\n' "${CALLS}" > "${STUB}/gradlew"
printf '#!/usr/bin/env bash\necho "adb $*" >> "%s"\n[ "$1" != devices ] || printf "List of devices attached\\nemulator-5554\\tdevice\\n"\n' \
	"${CALLS}" > "${STUB}/adb"
# LinkKeyReporter, run with -r: adb prints what ${REPORT} holds, then exits with
# STUB_REPORT_RC. report <status line>...: a device's output with those lines,
# each ended by a carriage return as adb shell may do.
REPORT="${T}/report"
printf 'case "$*" in *" -r "*LinkKeyReporter*) cat "%s"; exit "${STUB_REPORT_RC:-0}" ;; esac\n' \
	"${REPORT}" >> "${STUB}/adb"
report() {
	printf '%s\r\n' 'INSTRUMENTATION_STATUS: numtests=1' 'INSTRUMENTATION_STATUS_CODE: 1' "$@" \
		'INSTRUMENTATION_CODE: -1' > "${REPORT}"
}
# A made-up key: 32 fixed bytes whose base64 holds a "+", a "/" and a "=".
LINK_KEY="$({
	printf '\xab\xcd\xef\x01\x23\x45\x67\x89%.0s' 1 2 3
	printf '\xab\xcd\xef\xfb\xf3\x45\x67\x89'
} | base64)"
KEY_STATUS="INSTRUMENTATION_STATUS: linkPublicKey=${LINK_KEY}"
report "${KEY_STATUS}" 'INSTRUMENTATION_STATUS_CODE: 2'
chmod +x "${STUB}/gradlew" "${STUB}/adb"
# Make expands ADB and GRADLEW unquoted in its recipes, so quote the stub paths
# for the recipe shell: T may hold a space (a symlinked TMPDIR resolved to its
# physical path).
STUBS=(ADB="$(printf '%q' "${STUB}/adb")" GRADLEW="$(printf '%q' "${STUB}/gradlew")")
# setup <home> [NAME=VALUE...] -- <make args>: mk with the stubs; sets CALLED.
setup() {
	rm -f "${CALLS}"
	local home=$1
	shift
	local envs=()
	while [ "$1" != -- ]; do
		envs+=("$1")
		shift
	done
	shift
	mk "${home}" "${envs[@]}" -- "${STUBS[@]}" "$@"
	CALLED=''
	[ ! -f "${CALLS}" ] || CALLED=$(< "${CALLS}")
}
# mk_probe_hint: the probe command e2e-setup printed in OUT, as pasted.
mk_probe_hint() {
	local line
	while IFS= read -r line; do
		[[ ${line} != *cmd/e2eprobe* ]] || printf '%s' "${line#  }"
	done <<< "${OUT}"
}

ROOT="${WITH_APP}" setup "${T}/home-empty" -- e2e-setup
check "(j) make e2e-setup, default checkout: runs" eq "${RC}" 0
check "(j) make e2e-setup, default checkout: the probe hint cds to ../go-xkey" \
	has "${OUT}" "cd -P $(printf '%q' "${DEFAULT_ARG}") && go run ./cmd/e2eprobe"
check "(j) make e2e-setup, default checkout: the pasted probe hint runs the probe in it" \
	eq "$(paste_hint "$(mk_probe_hint)")" "${DEFAULT}|run ./cmd/e2eprobe localhost:8444"
setup "${T}/home-empty" GOXKEY_DIR="${SPACED}" -- e2e-setup
check "(j) make e2e-setup, exported GOXKEY_DIR: runs" eq "${RC}" 0
check "(j) make e2e-setup, exported GOXKEY_DIR: the probe hint cds to it" \
	has "${OUT}" "cd -P $(printf '%q' "${SPACED}") && go run ./cmd/e2eprobe"
check "(j) make e2e-setup, exported GOXKEY_DIR: the pasted probe hint runs the probe in it" \
	eq "$(paste_hint "$(mk_probe_hint)")" "${SPACED}|run ./cmd/e2eprobe localhost:8444"
setup "${T}/home-empty" -- GOXKEY_DIR="${SPACED}" e2e-setup
check "(j) make e2e-setup, command-line GOXKEY_DIR: runs" eq "${RC}" 0
check "(j) make e2e-setup, command-line GOXKEY_DIR: the pasted probe hint runs the probe in it" \
	eq "$(paste_hint "$(mk_probe_hint)")" "${SPACED}|run ./cmd/e2eprobe localhost:8444"
check "(j) make e2e-setup, exported GOXKEY_DIR: the helper reads it" \
	has "${OUT}" "go run ./cmd/e2eprobe $("${HELPER}" "${SPACED}" localhost:8444)"
check "(j) make e2e-setup, exported GOXKEY_DIR: sets up the device" \
	has "${CALLED}" "TcpHsmSettingEnabler"

# ---- (k) setup targets: validation first under -j, paths are data, device-only path ----
for target in e2e-setup e2e-setup-usb; do
	ROOT="${WITH_APP}" setup "${T}/home" GOXKEY_DIR="${T}/emptydir" -- -j8 "${target}"
	check "(k) make -j8 ${target}, invalid checkout: fails" eq "$((RC != 0))" 1
	check "(k) make -j8 ${target}, invalid checkout: neither Gradle nor adb runs" eq "${CALLED}" ''
	ROOT="${APP}" setup "${T}/home" MAKEFLAGS=-j8 -- "${target}"
	check "(k) ${target}, MAKEFLAGS=-j8, no default checkout: fails" eq "$((RC != 0))" 1
	check "(k) ${target}, MAKEFLAGS=-j8, no default checkout: neither Gradle nor adb runs" eq "${CALLED}" ''
done

# A checkout whose name holds a double quote, a literal $$ and shell
# substitutions: the check gets it as one argument, nothing in it runs, and
# make keeps the $$ (a make command-line value too) rather than collapsing it.
ODD="${T}/odd/q\"uote d\$\$ \$(touch ${T}/pwned) \`touch ${T}/pwned2\`/go-xkey"
goxkey_tree "${ODD}"
mk "${T}/home-empty" GOXKEY_DIR="${ODD}" -- goxkey-layout
check "(k) make goxkey-layout, quote and \$(...) in GOXKEY_DIR: passes" eq "${RC}" 0
check "(k) make goxkey-layout, quote and \$(...) in GOXKEY_DIR: runs nothing" \
	eq "$([ -e "${T}/pwned" ] || [ -e "${T}/pwned2" ] && echo ran)" ''
setup "${T}/home-empty" GOXKEY_DIR="${ODD}" -- e2e-setup-usb
check "(k) make e2e-setup-usb, quote and \$(...) in GOXKEY_DIR: runs" eq "${RC}" 0
check "(k) make e2e-setup-usb, quote and \$(...) in GOXKEY_DIR: runs nothing" \
	eq "$([ -e "${T}/pwned" ] || [ -e "${T}/pwned2" ] && echo ran)" ''
setup "${T}/home-empty" GOXKEY_DIR="${ODD}" -- e2e-setup
check "(k) make e2e-setup, quote and \$(...) in GOXKEY_DIR: runs" eq "${RC}" 0
check "(k) make e2e-setup, quote and \$(...) in GOXKEY_DIR: the pasted probe hint runs the probe in it" \
	eq "$(paste_hint "$(mk_probe_hint)")" "${ODD}|run ./cmd/e2eprobe localhost:8444"
check "(k) make e2e-setup, quote and \$(...) in GOXKEY_DIR: the hint and its paste run nothing else" \
	eq "$([ -e "${T}/pwned" ] || [ -e "${T}/pwned2" ] && echo ran)" ''
# The same path as a make command-line argument: make keeps it literal.
mk "${T}/home-empty" -- GOXKEY_DIR="${ODD}" goxkey-layout
check "(k) make goxkey-layout GOXKEY_DIR=<quote and \$(...)>: passes" eq "${RC}" 0
check "(k) make goxkey-layout GOXKEY_DIR=<quote and \$(...)>: runs nothing" \
	eq "$([ -e "${T}/pwned" ] || [ -e "${T}/pwned2" ] && echo ran)" ''
setup "${T}/home-empty" -- GOXKEY_DIR="${ODD}" e2e-setup
check "(k) make e2e-setup GOXKEY_DIR=<quote and \$(...)>: runs" eq "${RC}" 0
check "(k) make e2e-setup GOXKEY_DIR=<quote and \$(...)>: the pasted probe hint runs the probe in it" \
	eq "$(paste_hint "$(mk_probe_hint)")" "${ODD}|run ./cmd/e2eprobe localhost:8444"
check "(k) make e2e-setup GOXKEY_DIR=<quote and \$(...)>: runs nothing" \
	eq "$([ -e "${T}/pwned" ] || [ -e "${T}/pwned2" ] && echo ran)" ''
mk "${T}/home-empty" -- GOXKEY_DIR="${T}/dollar/\$(HOME)" goxkey-layout
check "(k) make goxkey-layout GOXKEY_DIR=<\$(HOME)>: checks the literal path" \
	has "${ERR}" "${T}/dollar/\$(HOME)/go.mod is missing"
# A relative checkout resolves from make's directory (ROOT): the printed probe
# command anchors it there, so the paste neither reads a leading '-' as a cd
# option nor follows CDPATH to a decoy checkout of the same relative name.
# mktemp makes each top directory fresh for this run, so the cleanup removes
# only what this run created, never existing work at a guessed name.
REL_TOPS=()
rm_rel_tops() {
	local top
	for top in "${REL_TOPS[@]}"; do
		rm -rf "${ROOT:?}/${top:?}"
	done
	REL_TOPS=()
}
trap 'rm -rf "${T}"; rm_rel_tops' EXIT
for prefix in -xk-e2e-rel xk-e2e-rel; do
	top=$(mktemp -d "${ROOT}/${prefix}.XXXXXX") || exit 1
	REL_TOPS+=("${top##*/}")
done
ROOT_P=$(cd "${ROOT}" && pwd -P)
for rel in "${REL_TOPS[0]}/work trees/go-xkey" "${REL_TOPS[1]}/go-xkey"; do
	goxkey_tree "${ROOT}/${rel}"
	goxkey_tree "${T}/decoy/${rel}"
	setup "${T}/home-empty" GOXKEY_DIR="${rel}" -- e2e-setup
	check "(k) make e2e-setup, relative GOXKEY_DIR ${rel}: runs" eq "${RC}" 0
	check "(k) make e2e-setup, relative GOXKEY_DIR ${rel}: the probe hint cds to the absolute checkout" \
		has "${OUT}" "cd -P $(printf '%q' "${ROOT_P}/${rel}") && go run ./cmd/e2eprobe"
	check "(k) make e2e-setup, relative GOXKEY_DIR ${rel}: the pasted probe hint, CDPATH set, runs the probe in it" \
		eq "$(CDPATH="${T}/decoy" paste_hint "$(mk_probe_hint)")" "${ROOT_P}/${rel}|run ./cmd/e2eprobe localhost:8444"
	setup "${T}/home-empty" -- GOXKEY_DIR="${rel}" e2e-setup
	check "(k) make e2e-setup GOXKEY_DIR=${rel}: the pasted probe hint runs the probe in it" \
		eq "$(paste_hint "$(mk_probe_hint)")" "${ROOT_P}/${rel}|run ./cmd/e2eprobe localhost:8444"
done
# A symlink followed by '..': the check and the helper resolve link/.. through
# the filesystem (to the link target's parent), so the pasted cd -P must run
# the probe there, not drop 'link' and land in the checkout beside it.
T_P=$(cd -P "${T}" && pwd)
goxkey_tree "${T}/elsewhere/go-xkey"
mkdir -p "${T}/elsewhere/sub"
ln -s "${T}/elsewhere/sub" "${ROOT}/${REL_TOPS[1]}/link"
rel="${REL_TOPS[1]}/link/../go-xkey"
setup "${T}/home-empty" GOXKEY_DIR="${rel}" -- e2e-setup
check "(k) make e2e-setup, relative GOXKEY_DIR link/../go-xkey: runs" eq "${RC}" 0
check "(k) make e2e-setup, relative GOXKEY_DIR link/../go-xkey: the probe hint cds physically" \
	has "${OUT}" "cd -P $(printf '%q' "${ROOT_P}/${rel}") && go run ./cmd/e2eprobe"
check "(k) make e2e-setup, relative GOXKEY_DIR link/../go-xkey: the pasted probe hint runs the probe in the checked tree" \
	eq "$(paste_hint "$(mk_probe_hint)")" "${T_P}/elsewhere/go-xkey|run ./cmd/e2eprobe localhost:8444"
# make run from a directory whose name ends in a newline: the anchor keeps the
# whole name (a bare $(pwd -P) would strip the newline and name another path).
NL_DIR="${T_P}/nl"$'\n'
mkdir "${NL_DIR}"
ln -s "${ROOT}/Makefile" "${ROOT}/scripts" "${NL_DIR}/"
goxkey_tree "${NL_DIR}/sub/go-xkey"
ROOT="${NL_DIR}" setup "${T}/home-empty" GOXKEY_DIR=sub/go-xkey -- e2e-setup
check "(k) make e2e-setup from a directory ending in a newline: runs" eq "${RC}" 0
check "(k) make e2e-setup from a directory ending in a newline: the pasted probe hint runs the probe in it" \
	eq "$(paste_hint "$(mk_probe_hint)")" "${NL_DIR}/sub/go-xkey|run ./cmd/e2eprobe localhost:8444"
# Work beside the fixtures under a like name (here made for the check) is
# not this run's to remove.
KEEP=$(mktemp -d "${ROOT}/xk-e2e-rel.XXXXXX")
touch "${KEEP}/work"
# Save the fixture paths: rm_rel_tops empties REL_TOPS.
REL_FIXTURES=("${ROOT}/${REL_TOPS[0]}" "${ROOT}/${REL_TOPS[1]}")
rm_rel_tops
check "(k) relative GOXKEY_DIR fixtures: the cleanup removes both fixture trees" \
	eq "$([ -e "${REL_FIXTURES[0]}" ] || [ -L "${REL_FIXTURES[0]}" ] || echo 0)|$([ -e "${REL_FIXTURES[1]}" ] || [ -L "${REL_FIXTURES[1]}" ] || echo 1)" "0|1"
check "(k) relative GOXKEY_DIR fixtures: the cleanup leaves other work under a like name" \
	eq "$([ -e "${KEEP}/work" ] && echo kept)" kept
rm -rf "${KEEP:?}"

mk "${T}/home-empty" GOXKEY_DIR="${T}/odd/q\"uote" -- goxkey-layout
check "(k) make goxkey-layout, quote in an invalid GOXKEY_DIR: names it" \
	has "${ERR}" "${T}/odd/q\"uote/go.mod is missing"

# The device-only targets set up the phone for a probe run from go-xkms/xkey:
# no desktop checkout is needed.
ROOT="${APP}" setup "${T}/home-empty" -- e2e-device
check "(k) make e2e-device, no checkout: runs" eq "${RC}" 0
# Gradle's flags follow the caller (GRADLE_OFFLINE=true in CI adds --offline),
# so match the task on a gradle line, not one exact command line.
built=''
while read -ra words; do
	[ "${words[0]:-}" = gradle ] || continue
	for w in "${words[@]:1}"; do
		[ "${w}" != assembleDebugAndroidTest ] || built=yes
	done
done <<< "${CALLED}"
check "(k) make e2e-device: builds the test APK" eq "${built}" yes
check "(k) make e2e-device: installs the test APK" \
	has "${CALLED}" "adb install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk"
check "(k) make e2e-device: turns TCP pairing on" has "${CALLED}" "TcpHsmSettingEnabler"
# settings_steps: the helpers of CALLED that are to change the app's own settings.
settings_steps() {
	local line
	while IFS= read -r line; do
		[[ ${line} == "adb shell am instrument "*" -e settings app "* ]] || continue
		line=${line#* -e class }
		printf '%s\n' "${line%% *}"
	done <<< "${CALLED}"
}
check "(k) make e2e-device: sets the app's own settings, in that step only" \
	eq "$(settings_steps)" "com.automatethethings.xkey.e2e.TcpHsmSettingEnabler"
check "(k) make e2e-device: forwards :8444" has "${CALLED}" "adb forward tcp:8444 tcp:8444"
check "(k) make e2e-device: reads the link key after turning TCP pairing on" \
	has "${CALLED#*TcpHsmSettingEnabler}" "LinkKeyReporter"
# key_lines: the lines of OUT that name the link public key.
key_lines() {
	local line
	while IFS= read -r line; do
		[[ ${line} != *"link public key"* ]] || printf '%s\n' "${line}"
	done <<< "${OUT}"
}
check "(k) make e2e-device: prints one line with the link public key, no carriage return" \
	eq "$(key_lines)" "link public key: ${LINK_KEY}"
report 'INSTRUMENTATION_STATUS: stack=the store cannot be opened' 'INSTRUMENTATION_STATUS_CODE: -2'
ROOT="${APP}" setup "${T}/home-empty" -- e2e-device
check "(k) make e2e-device, no key reported: fails" eq "$((RC != 0))" 1
check "(k) make e2e-device, no key reported: says so" \
	has "${ERR}" "the device did not report exactly one link public key"
check "(k) make e2e-device, no key reported: shows the device's output" \
	has "${ERR}" "stack=the store cannot be opened"
check "(k) make e2e-device, no key reported: prints no key line" eq "$(key_lines)" ''
report "${KEY_STATUS}" "${KEY_STATUS}"
ROOT="${APP}" setup "${T}/home-empty" -- e2e-device
check "(k) make e2e-device, two keys reported: fails" eq "$((RC != 0))" 1
check "(k) make e2e-device, two keys reported: prints no key line" eq "$(key_lines)" ''
report "${KEY_STATUS}"
ROOT="${APP}" setup "${T}/home-empty" STUB_REPORT_RC=1 -- e2e-device
check "(k) make e2e-device, adb fails: fails" eq "$((RC != 0))" 1
check "(k) make e2e-device, adb fails: prints no key line" eq "$(key_lines)" ''
ROOT="${APP}" setup "${T}/home-empty" -- e2e-device-usb
check "(k) make e2e-device-usb, no checkout: runs" eq "${RC}" 0
check "(k) make e2e-device-usb: turns Native USB on" has "${CALLED}" "NativeUsbSettingEnabler"
check "(k) make e2e-device-usb: sets the app's own settings" \
	eq "$(settings_steps)" "com.automatethethings.xkey.e2e.NativeUsbSettingEnabler"
check "(k) make e2e-device-usb: forwards no port" lacks "${CALLED}" "forward"

# ---- (p) scripts/webauthn-backend.sh start, its go-xkms checkout ----
# A fake curl reports a healthy server; the fake go builds nothing, so the
# server the script starts ends at once.
printf '#!/bin/sh\nexit 0\n' > "${T}/bin/curl"
chmod +x "${T}/bin/curl"
mkdir -p "${T}/rp"
# rp <app dir> <home> [NAME=VALUE...]: webauthn-backend.sh start, GOXKMS_DIR
# unset unless given; sets RC, ERR and GODIR, where the fake go ran.
rp() {
	local app=$1 home=$2
	shift 2
	RC=0
	: > "${GOLOG}"
	rm -f "${T:?}/rp/xkey-webauthn-backend/rp.pid"
	env -u GOXKMS_DIR HOME="${home}" ADB="${T}/sdk/platform-tools/adb" TMPDIR="${T}/rp" \
		PATH="${FAKE_PATH}" "$@" bash "${app}/scripts/webauthn-backend.sh" start \
		> "${T}/out" 2> "${T}/err" || RC=$?
	ERR=$(< "${T}/err")
	GODIR=$(< "${GOLOG}")
	GODIR=${GODIR%%|*}
}
RP_DEFAULT="${WITH_APP%/*}/go-xkms"
mkdir -p "${RP_DEFAULT}/examples/webauthn/server"
rp "${WITH_APP}" "${T}/home-empty"
check "(p) webauthn-backend.sh, default checkout: builds in ../go-xkms" eq "${RC}/${GODIR}" "0/${RP_DEFAULT}"
cd "${CALLER}"
rp ../../xkey-android "${T}/home"
check "(p) webauthn-backend.sh, default checkout, another directory: builds in ../go-xkms of the repository" \
	eq "${RC}/${GODIR}" "0/${RP_DEFAULT}"
cd "${WITH_APP%/*}"
rp xkey-android "${T}/home" CDPATH="${T}/cdpath/a/b"
check "(p) webauthn-backend.sh, default checkout, CDPATH set: builds in ../go-xkms of the repository" \
	eq "${RC}/${GODIR}" "0/${RP_DEFAULT}"
cd "${ROOT}"
rp "${APP}" "${T}/home"
check "(p) webauthn-backend.sh, no default checkout: fails" eq "${RC}" 1
check "(p) webauthn-backend.sh, no default checkout: names the variable and the default path" \
	has "${ERR}" "GOXKMS_DIR=${APP}/../go-xkms is not a go-xkms checkout"
check "(p) webauthn-backend.sh, no default checkout: builds nothing" eq "${GODIR}" ""
RP_ODD="${T}/odd/rp\"uote \$(touch ${T}/pwned)/go-xkms"
mkdir -p "${RP_ODD}/examples/webauthn/server"
rp "${WITH_APP}" "${T}/home" GOXKMS_DIR="${RP_ODD}"
check "(p) webauthn-backend.sh, quote and \$(...) in GOXKMS_DIR: builds in it" eq "${RC}/${GODIR}" "0/${RP_ODD}"
check "(p) webauthn-backend.sh, quote and \$(...) in GOXKMS_DIR: runs nothing" \
	eq "$([ -e "${T}/pwned" ] && echo ran)" ''
# Relative: a leading dash, with a CDPATH decoy, and a link followed by '..'.
RP_W="${T}/rprel/work"
mkdir -p "${RP_W}/-rp/go-xkms/examples/webauthn/server" "${RP_W}/go-xkms/examples/webauthn/server" \
	"${T}/decoy/-rp/go-xkms/examples/webauthn/server" \
	"${T}/rprel/elsewhere/go-xkms/examples/webauthn/server" "${T}/rprel/elsewhere/sub"
ln -s "${T}/rprel/elsewhere/sub" "${RP_W}/link"
cd "${RP_W}"
rp "${WITH_APP}" "${T}/home" GOXKMS_DIR=-rp/go-xkms CDPATH="${T}/decoy"
check "(p) webauthn-backend.sh, relative GOXKMS_DIR with a leading dash, CDPATH set: builds in it" \
	eq "${RC}/${GODIR}" "0/${RP_W}/-rp/go-xkms"
rp "${WITH_APP}" "${T}/home" GOXKMS_DIR=link/../go-xkms
check "(p) webauthn-backend.sh, GOXKMS_DIR link/../go-xkms: builds in the checked tree" \
	eq "${RC}/${GODIR}" "0/${T}/rprel/elsewhere/go-xkms"
cd "${ROOT}"
# A repository and a caller's directory whose names end in a line feed.
NL_APP="${T_P}/nlapp/xkey-android"$'\n'
mkdir -p "${NL_APP}" "${T}/nlapp/go-xkms/examples/webauthn/server"
cp -r "${WITH_APP}/scripts" "${WITH_APP}/gradlew" "${NL_APP}/"
goxkey_tree "${T}/nlapp/go-xkey"
rp "${NL_APP}" "${T}/home-empty"
check "(p) webauthn-backend.sh, repository ending in a newline: builds in ../go-xkms" \
	eq "${RC}/${GODIR}" "0/${T_P}/nlapp/go-xkms"
APP="${NL_APP}" dev "${T}/home-empty"
check "(p) dev-interactive.sh, repository ending in a newline: the probe builds in ../go-xkey" \
	eq "${RC}/${GOCALLS}" "0/${T_P}/nlapp/go-xkey|build -o /tmp/xkey-e2eprobe ./cmd/e2eprobe"
mkdir -p "${NL_APP}/sub/go-xkms/examples/webauthn/server"
cd "${NL_APP}"
rp "${WITH_APP}" "${T}/home-empty" GOXKMS_DIR=sub/go-xkms
check "(p) webauthn-backend.sh, relative GOXKMS_DIR from a directory ending in a newline: builds in it" \
	eq "${RC}/${GODIR}" "0/${NL_APP}/sub/go-xkms"
cd "${ROOT}"

# make webauthn-test with the real backend script and the fakes above; the
# stubbed adb and Gradle come from PATH, as the script reads ADB as one word.
# wt [NAME=VALUE...] -- <make args>: in WITH_APP; sets RC, CALLED and GODIR.
wt() {
	local envs=()
	while [ "$1" != -- ]; do
		envs+=("$1")
		shift
	done
	shift
	: > "${GOLOG}"
	rm -f "${T:?}/rp/xkey-webauthn-backend/rp.pid"
	ROOT="${WITH_APP}" setup "${T}/home-empty" TMPDIR="${T}/rp" PATH="${STUB}:${FAKE_PATH}" \
		"${envs[@]}" -- ADB=adb GRADLEW=gradlew "$@" webauthn-test
	GODIR=$(< "${GOLOG}")
	GODIR=${GODIR%%|*}
}
# The name holds what make would expand: $(HOME), and $$ to one $.
RP_MAKE="${T}/odd/\$(HOME) d\$\$ \$(shell touch ${T}/pwned)/go-xkms"
mkdir -p "${RP_MAKE}/examples/webauthn/server"
wt -- GOXKMS_DIR="${RP_MAKE}"
check "(p) make webauthn-test GOXKMS_DIR=<\$(HOME) and \$\$>: builds in the literal path" \
	eq "${RC}/${GODIR}" "0/${RP_MAKE}"
check "(p) make webauthn-test GOXKMS_DIR=<\$(HOME) and \$\$>: runs nothing in the name" \
	eq "$([ -e "${T}/pwned" ] && echo ran)" ''
check "(p) make webauthn-test: runs the WebAuthn test after the backend" has "${CALLED}" "e2e.WebAuthnE2ETest"
wt GOXKMS_DIR="${RP_MAKE}" --
check "(p) make webauthn-test, exported GOXKMS_DIR with \$(HOME) and \$\$: builds in the literal path" \
	eq "${RC}/${GODIR}" "0/${RP_MAKE}"
check "(p) make webauthn-test, exported GOXKMS_DIR: runs nothing in the name" \
	eq "$([ -e "${T}/pwned" ] && echo ran)" ''
wt --
check "(p) make webauthn-test, no GOXKMS_DIR: builds in the script's default" \
	eq "${RC}/${GODIR}" "0/${RP_DEFAULT}"

# ---- (q) make help lists every target with a description ----
# The targets are read here without the recipe's own pattern: any rule line
# with a "## " description, whatever characters its name has.
mk "${T}/home-empty" -- help
check "(q) make help: runs" eq "${RC}" 0
listed=' '
while read -r name _; do
	name=${name#$'\e[36m'}
	listed+="${name%$'\e[0m'} "
done <<< "${OUT}"
described=0 unlisted=''
while IFS= read -r line; do
	[[ ${line} =~ ^([^[:space:]#:=][^:=]*):[^=].*'## ' ]] || continue
	for name in ${BASH_REMATCH[1]}; do
		described=$((described + 1))
		[[ ${listed} == *" ${name} "* ]] || unlisted+="${name} "
	done
done < "${ROOT}/Makefile"
[ -z "${unlisted}" ] || echo "  make help leaves out: ${unlisted}"
check "(q) make help: lists every target with a description" eq "$((described > 0))/${unlisted}" "1/"
check "(q) make help: lists e2e-setup, a name with a digit" has "${listed}" " e2e-setup "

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
check "(g) Makefile: e2e-setup checks the go-xkey layout first" \
	eq "${setup_deps%% }" "e2e-setup: goxkey-layout"
check "(g) Makefile: e2e-setup sets up the device only after the check" \
	has "${recipe}" '$(MAKE) --no-print-directory e2e-device'
check "(g) Makefile: e2e-setup-usb checks the go-xkey layout first" \
	eq "${usb_deps%% }" "e2e-setup-usb: goxkey-layout"
check "(g) Makefile: GOXKEY_DIR reaches recipes through the environment" has "${MK}" $'\nexport GOXKEY_DIR\n'
check "(g) Makefile: goxkey-layout passes \$GOXKEY_DIR as a quoted shell variable" \
	has "${layout_recipe}" './scripts/goxkey-layout.sh "$$GOXKEY_DIR"'
check "(g) Makefile: the probe hint passes \$GOXKEY_DIR as a quoted shell variable" \
	lacks "${probe_hint}" '$(GOXKEY_DIR)'
check "(g) Makefile: lint-gates lists e2eprobe-args-test" has " ${gates#lint-gates:} " " e2eprobe-args-test "

# Run every check once more with TMPDIR reached through a symlink: the
# scripts under test log physical cd -P paths, so the fixture root must be
# resolved to its physical path for the (i)/(j)/(k) path checks to hold. The
# link and its target live under T, so the EXIT trap removes them.
symlink_tmp_run() {
	local real link line rc=0
	# The link name has no space but its target does: the physical T the
	# nested run resolves holds a space every path it hands make must survive.
	real=$(mktemp -d "${T}/tmp real.XXXXXX") || return 1
	link="${T}/tmplink"
	ln -s "${real}" "${link}" || return 1
	E2EPROBE_ARGS_SYMLINK_TMP=1 TMPDIR="${link}" bash "${BASH_SOURCE[0]}" \
		> "${T}/symlink-run" 2>&1 || rc=$?
	while IFS= read -r line; do
		case ${line} in
		'FAIL '*) echo "  symlinked TMPDIR: ${line}" ;;
		esac
	done < "${T}/symlink-run"
	return "${rc}"
}
if [ -z "${E2EPROBE_ARGS_SYMLINK_TMP:-}" ]; then
	check "(i) TMPDIR through a symlink: every check passes" symlink_tmp_run
fi

if [ "${FAILED}" != 0 ]; then
	echo "e2eprobe-args-test: FAILED (${FAILED} of ${CHECKS} checks)"
	exit 1
fi
echo "e2eprobe-args-test: ok (${CHECKS} checks)"
