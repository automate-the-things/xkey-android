#!/usr/bin/env bash
# Offline test of scripts/release-bundle-verify.sh with stubbed java
# (bundletool), jarsigner and keytool: it prints versionCode and signer only
# for a valid, verified bundle with one signer, and refuses everything else.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
verify="$root/scripts/release-bundle-verify.sh"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/bin"
printf 'aab fixture' > "$tmp/app.aab"
printf 'jar fixture' > "$tmp/bundletool.jar"
: > "$tmp/empty.aab"

# java -jar <bundletool> validate|dump ...: VALIDATE_RC, DUMP_OUT, DUMP_RC.
cat > "$tmp/bin/java" <<'EOF'
#!/bin/bash
case "$3" in
validate) echo "validated"; exit "${VALIDATE_RC:-0}" ;;
dump) printf '%s\n' "${DUMP_OUT-1001000}"; exit "${DUMP_RC:-0}" ;;
esac
exit 9
EOF
cat > "$tmp/bin/jarsigner" <<'EOF'
#!/bin/bash
printf '%b\n' "${JARSIGNER_OUT-\njar verified.\n\nWarning: fixture}"
exit "${JARSIGNER_RC:-0}"
EOF
cat > "$tmp/bin/keytool" <<'EOF'
#!/bin/bash
printf '%b\n' "${KEYTOOL_OUT-Signer #1:\n\nCertificate #1:\n\t SHA256: AB:CD:${SIGNER_TAIL:-EF}}"
exit "${KEYTOOL_RC:-0}"
EOF
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH"

digest_colons=$(printf 'AB:%.0s' $(seq 1 31))AB
digest=$(printf 'ab%.0s' $(seq 1 32))
export KEYTOOL_OUT="Signer #1:\n\nCertificate #1:\n\t SHA1: 00:11\n\t SHA256: $digest_colons"

failures=0
expect_ok() {
	local out
	if ! out=$("$verify" "$tmp/app.aab" "$tmp/bundletool.jar" 2> "$tmp/err"); then
		echo "FAIL ok case $1: refused: $(cat "$tmp/err")" >&2
		failures=$((failures + 1))
	elif [ "$out" != "$(printf 'versionCode=1001000\nsigner=%s' "$digest")" ]; then
		echo "FAIL ok case $1: printed '$out'" >&2
		failures=$((failures + 1))
	fi
}
expect_refused() {
	local name=$1 want=$2 out
	shift 2
	if out=$(env "$@" "$verify" "${AAB:-$tmp/app.aab}" "$tmp/bundletool.jar" 2> "$tmp/err"); then
		echo "FAIL $name: accepted, printed '$out'" >&2
		failures=$((failures + 1))
	elif [ -n "$out" ]; then
		echo "FAIL $name: refused but printed '$out'" >&2
		failures=$((failures + 1))
	elif ! grep -qF -- "$want" "$tmp/err"; then
		echo "FAIL $name: stderr lacks '$want': $(cat "$tmp/err")" >&2
		failures=$((failures + 1))
	fi
}

expect_ok "valid bundle"
expect_refused "validate fails" "bundletool validate failed" VALIDATE_RC=1
expect_refused "dump fails" "bundletool dump manifest failed" DUMP_RC=1
expect_refused "empty versionCode" "no positive versionCode" DUMP_OUT=
expect_refused "zero versionCode" "no positive versionCode" DUMP_OUT=0
expect_refused "text versionCode" "no positive versionCode" DUMP_OUT=abc
expect_refused "jarsigner fails" "jarsigner -verify failed" JARSIGNER_RC=1
expect_refused "unsigned jar" "did not verify" "JARSIGNER_OUT=\njar is unsigned."
expect_refused "keytool fails" "keytool -printcert failed" KEYTOOL_RC=1
expect_refused "no signer" "found 0" "KEYTOOL_OUT=Not a signed jar file"
expect_refused "two signers" "found 2" \
	"KEYTOOL_OUT=Signer #1:\n\t SHA256: $digest_colons\nSigner #2:\n\t SHA256: CD:$digest_colons"
expect_refused "short digest" "not 64 hex digits" "KEYTOOL_OUT=Signer #1:\n\t SHA256: AB:CD"
AAB="$tmp/empty.aab" expect_refused "empty bundle" "not found or empty"
AAB="$tmp/missing.aab" expect_refused "missing bundle" "not found or empty"
if "$verify" "$tmp/app.aab" > /dev/null 2>&1; then
	echo "FAIL one argument accepted" >&2
	failures=$((failures + 1))
fi

[ "$failures" = 0 ] || { echo "release-bundle-verify-test: $failures failure(s)" >&2; exit 1; }
echo "release-bundle-verify-test: ok"
