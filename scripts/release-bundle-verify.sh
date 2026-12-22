#!/usr/bin/env bash
# Verify a signed Android App Bundle before it is published or checked:
# bundletool validate passes, its JAR signature verifies, and it has exactly
# one signer certificate. On success prints, and nothing else on stdout:
#   versionCode=<the bundle's versionCode>
#   signer=<the signer certificate's SHA-256, lowercase hex>
# The caller compares both against what it expects (the release tag's
# versionCode, the APK's signer). Exit 0 verified, 1 refused.
# Used by .github/workflows/release.yml and scripts/release-check.sh.
#
# Usage: release-bundle-verify.sh <bundle.aab> <bundletool.jar>
set -euo pipefail

fail() {
	echo "release-bundle-verify: $*" >&2
	exit 1
}

[ $# -eq 2 ] || fail "usage: release-bundle-verify.sh <bundle.aab> <bundletool.jar>"
aab=$1
bundletool=$2
[ -s "$aab" ] || fail "App Bundle not found or empty: $aab"
[ -s "$bundletool" ] || fail "bundletool jar not found or empty: $bundletool"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

java -jar "$bundletool" validate --bundle="$aab" > "$work/validate.txt" 2>&1 \
	|| { cat "$work/validate.txt" >&2; fail "bundletool validate failed for $aab"; }

code=$(java -jar "$bundletool" dump manifest --bundle="$aab" \
	--xpath=/manifest/@android:versionCode 2> "$work/dump.err") \
	|| { cat "$work/dump.err" >&2; fail "bundletool dump manifest failed for $aab"; }
[[ "$code" =~ ^[1-9][0-9]{0,9}$ ]] \
	|| fail "$aab has no positive versionCode (bundletool printed '$code')"

# An App Bundle is JAR-signed (v1). Not -strict: bundletool writes
# META-INF/MANIFEST.MF after the entries, and -strict turns the resulting
# "signed in JarFile but not in JarInputStream" warnings into a failure.
# Without -strict an unsigned jar also exits 0, so "jar verified." is required.
jarsigner -verify "$aab" > "$work/jarsigner.txt" 2>&1 \
	|| { cat "$work/jarsigner.txt" >&2; fail "jarsigner -verify failed for $aab"; }
[ "$(awk '$0 == "jar verified." { n++ } END { print n + 0 }' "$work/jarsigner.txt")" = 1 ] \
	|| { cat "$work/jarsigner.txt" >&2; fail "jarsigner did not verify $aab (unsigned or partly signed)"; }

keytool -printcert -jarfile "$aab" > "$work/certs.txt" 2>&1 \
	|| { cat "$work/certs.txt" >&2; fail "keytool -printcert failed for $aab"; }
signers=$(awk '$1 == "SHA256:" { gsub(":", "", $2); print tolower($2) }' "$work/certs.txt" | sort -u)
count=$(printf '%s\n' "$signers" | awk 'NF { n++ } END { print n + 0 }')
[ "$count" = 1 ] \
	|| { cat "$work/certs.txt" >&2; fail "expected exactly one signer certificate in $aab, found $count"; }
[[ "$signers" =~ ^[0-9a-f]{64}$ ]] \
	|| fail "signer certificate SHA-256 of $aab is not 64 hex digits: '$signers'"

printf 'versionCode=%s\nsigner=%s\n' "$code" "$signers"
