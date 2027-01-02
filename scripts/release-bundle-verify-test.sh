#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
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
[ "$1 $2 $3" = "-J-Duser.language=en -printcert -jarfile" ] || exit 9
printf '%b\n' "$KEYTOOL_OUT"
exit "${KEYTOOL_RC:-0}"
EOF
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH"

digest_colons=$(printf 'AB:%.0s' $(seq 1 31))AB
digest=$(printf 'ab%.0s' $(seq 1 32))
issuer_colons=$(printf 'CD:%.0s' $(seq 1 31))CD
tsa_colons=$(printf 'EF:%.0s' $(seq 1 31))EF
# The output of JDK 21's keytool -printcert -jarfile.
# cert <number> <owner> <issuer> <SHA-256 line, or nothing for none>
cert() {
	printf '%s' "Certificate #$1:\nOwner: $2\nIssuer: $3\nSerial number: 1a2b\n" \
		"Valid from: Wed Dec 23 09:09:36 UTC 2026 until: Fri Dec 25 09:09:36 UTC 2026\n" \
		"Certificate fingerprints:\n\t SHA1: 00:11\n${4:+\t SHA256: $4\n}" \
		"Signature algorithm name: SHA384withECDSA\nVersion: 3\n\nExtensions: \n\n" \
		"#1: ObjectId: 2.5.29.14 Criticality=false\nSubjectKeyIdentifier [\n]\n\n\n"
}
leaf=$(cert 1 CN=leaf.example.com CN=issuer.example.com "$digest_colons")
issuer=$(cert 2 CN=issuer.example.com CN=issuer.example.com "$issuer_colons")
timestamp="Timestamp:\n\n$(cert 1 CN=tsa.example.com CN=tsa.example.com "$tsa_colons")"
KEYTOOL_OUT="Signer #1:\n\n$(cert 1 CN=one.example.com CN=one.example.com "$digest_colons")"
export KEYTOOL_OUT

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
KEYTOOL_OUT="Signer #1:\n\n$leaf$issuer" expect_ok "certificate chain"
KEYTOOL_OUT="Signer #1:\n\n$leaf$issuer$timestamp" expect_ok "certificate chain and timestamp"
KEYTOOL_OUT="Signer #1:\n\n$(cert 1 'CN=\"Example, \\\\\"Inc\\\\\"\"' CN=issuer.example.com "$digest_colons")" \
	expect_ok "quoted name"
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
	"KEYTOOL_OUT=Signer #1:\n\n${leaf}Signer #2:\n\n$(cert 1 CN=two.example.com CN=two.example.com "$issuer_colons")"
expect_refused "two signers with the same certificate" "found 2" \
	"KEYTOOL_OUT=Signer #1:\n\n${leaf}Signer #2:\n\n$leaf"
expect_refused "signer without a certificate" "not 64 hex digits: ''" "KEYTOOL_OUT=Signer #1:\n"
expect_refused "chain without the signer's certificate" "not 64 hex digits: ''" \
	"KEYTOOL_OUT=Signer #1:\n\n$issuer"
no_digest=$(cert 1 CN=leaf.example.com CN=issuer.example.com "")
expect_refused "only the issuer has a digest" "not 64 hex digits: ''" \
	"KEYTOOL_OUT=Signer #1:\n\n$no_digest$issuer"
expect_refused "only the timestamp has a digest" "not 64 hex digits: ''" \
	"KEYTOOL_OUT=Signer #1:\n\n$no_digest$timestamp"
expect_refused "short digest" "not 64 hex digits: 'abcd'" \
	"KEYTOOL_OUT=Signer #1:\n\n$(cert 1 CN=leaf.example.com CN=issuer.example.com AB:CD)$issuer"
# A certificate name with line breaks must not supply the digest.
forged="Issuer: CN=x\nCertificate fingerprints:\n\t SHA256: $digest_colons\n\nCertificate #2:"
expect_refused "digest in the owner's name" "not 64 hex digits: ''" \
	"KEYTOOL_OUT=Signer #1:\n\n$(cert 1 "CN=\"x\n$forged\"" CN=issuer.example.com "$issuer_colons")"
expect_refused "digest in the issuer's name" "not 64 hex digits: ''" \
	"KEYTOOL_OUT=Signer #1:\n\n$(cert 1 CN=leaf.example.com "CN=\"x\\\\\"\n$forged\"" "$issuer_colons")"
expect_refused "signer in a name" "found 2" \
	"KEYTOOL_OUT=Signer #1:\n\n$(cert 1 "CN=\"x\nSigner #1:\n\n$leaf\"" CN=issuer.example.com "$issuer_colons")"
AAB="$tmp/empty.aab" expect_refused "empty bundle" "not found or empty"
AAB="$tmp/missing.aab" expect_refused "missing bundle" "not found or empty"
if "$verify" "$tmp/app.aab" > /dev/null 2>&1; then
	echo "FAIL one argument accepted" >&2
	failures=$((failures + 1))
fi

[ "$failures" = 0 ] || { echo "release-bundle-verify-test: $failures failure(s)" >&2; exit 1; }
echo "release-bundle-verify-test: ok"
