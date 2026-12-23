#!/usr/bin/env bash
# Offline test of scripts/release-bundle-verify.sh with stubbed java
# (bundletool), jarsigner and keytool: it prints versionCode and signer only
# for a valid bundle whose every entry one signer signed, and refuses
# everything else.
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
# The output of JDK 21's jarsigner -verify -verbose: LISTING is the entries.
cat > "$tmp/bin/jarsigner" <<'EOF'
#!/bin/bash
[ "$1 $2" = "-verify -verbose" ] || exit 9
legend='  s = signature was verified \n  m = entry is listed in manifest\n  k = at least one certificate was found in keystore\n  ? = unsigned entry'
signed='- Signed by "CN=one.example.com"\n    Digest algorithm: SHA-384\n    Signature algorithm: SHA384withRSA, 2048-bit key'
printf '%b\n' "${JARSIGNER_OUT-\n$LISTING\n\n$legend\n\n$signed\n\njar verified.\n\nWarning: \nThis jar contains entries whose signer certificate is self-signed.}"
echo "Picked up JAVA_TOOL_OPTIONS: fixture" >&2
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

# entry <flags, padded as jarsigner does> <size> <name>
entry() { printf '%s%7s Wed Dec 23 09:09:36 UTC 2026 %s' "$1" "$2" "$3"; }
manifest=$(entry 's    ' 391 META-INF/MANIFEST.MF)
one="$(entry '     ' 596 META-INF/ONE.SF)\n$(entry '     ' 1305 META-INF/ONE.RSA)"
two="$(entry '     ' 705 META-INF/TWO.SF)\n$(entry '     ' 1305 META-INF/TWO.RSA)"
payload="$(entry '     ' 0 base/)\n$(entry 'sm   ' 2 base/dex/classes.dex)\n$(entry 'smk  ' 2 'base/a b/n.txt')"
export LISTING="$manifest\n$one\n$payload"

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
expect_refused "unsigned jar" "did not verify" "JARSIGNER_OUT=\nno manifest.\n\njar is unsigned."
expect_refused "unsigned entry added after signing" "entry is not signed: base/added.txt" \
	"LISTING=$LISTING\n$(entry '    ?' 4 base/added.txt)"
expect_refused "entry in the manifest but not signed" "entry is not signed: base/added.txt" \
	"LISTING=$LISTING\n$(entry ' m   ' 4 base/added.txt)"
expect_refused "unsigned file under META-INF" "entry is not signed: META-INF/x.txt" \
	"LISTING=$LISTING\n$(entry '    ?' 4 META-INF/x.txt)"
expect_refused "unsigned directory with content" "entry is not signed: base/evil/" \
	"LISTING=$LISTING\n$(entry '    ?' 4 base/evil/)"
# An entry a second signer signed alone has the same flags as the others: the
# second signer's files show it, whatever keytool prints.
expect_refused "entry signed by a second signer only" "found 2 .SF and 2 signature blocks" \
	"LISTING=$manifest\n$two\n$one\n$payload\n$(entry 'sm   ' 4 base/added.txt)"
expect_refused "signature files of two names" "found 1 .SF and 1 signature blocks" \
	"LISTING=$manifest\n${two%%\\n*}\n${one##*\\n}\n$payload"
expect_refused "empty listing" "the listing has no signed entry" LISTING=
expect_refused "only signature files" "the listing has no signed entry" "LISTING=$manifest\n$one"
expect_refused "unknown listing" "unknown line in the listing: sm base/a.txt" \
	"LISTING=$LISTING\nsm base/a.txt"
expect_refused "no listing" "the listing has no legend" "JARSIGNER_OUT=\njar verified."
# A directory name with line breaks must not end the listing early.
expect_refused "line break in a name" "unknown line in the listing" \
	"LISTING=$LISTING\n$(entry '     ' 0 base/)\n\nx/\n$(entry '    ?' 4 base/added.txt)"
expect_refused "legend in a name" "unexpected legend in the listing" \
	"LISTING=$LISTING\n$(entry '     ' 0 base/)\n\n  s = signature was verified \nx/\n$(entry '    ?' 4 base/added.txt)"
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
