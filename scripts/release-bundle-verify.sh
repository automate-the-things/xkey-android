#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Verify a signed Android App Bundle before it is published or checked:
# bundletool validate passes, its JAR signature verifies and covers every
# entry, and it has exactly one signer. The signer's certificate may come
# with the chain that issued it. On success prints, and nothing else on stdout:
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
# Without -strict an unsigned jar also exits 0, so "jar verified." is
# required, and so does a signed jar with entries added afterwards (only a
# warning, still "jar verified."), so the -verbose listing is checked too.
jarsigner -verify -verbose "$aab" > "$work/jarsigner.txt" 2> "$work/jarsigner.err" \
	|| { cat "$work/jarsigner.txt" "$work/jarsigner.err" >&2; fail "jarsigner -verify failed for $aab"; }
[ "$(awk '$0 == "jar verified." { n++ } END { print n + 0 }' "$work/jarsigner.txt")" = 1 ] \
	|| { cat "$work/jarsigner.txt" "$work/jarsigner.err" >&2; fail "jarsigner did not verify $aab (unsigned)"; }

# The listing has one line for each entry, "<flags> <size> <date> <name>",
# then a blank line and the legend. Every entry must have the flags s
# (signature verified) and m (in the manifest). The only entries without them
# are empty directories and one signer's own files: one META-INF/<name>.SF
# with its <name>.RSA, .DSA or .EC. Any line this does not know is refused.
# Below, keytool requires one signer over all the entries, so
# together every entry is signed by that signer.
LC_ALL=C awk '
	function bad(why) { if (++n <= 20) print why }
	/^  s = signature was verified *$/ {
		if (!blank || legend++) bad("unexpected legend in the listing")
		next
	}
	legend { next }
	/^$/ && !entries { next }
	/^$/ && !blank { blank = 1; next }
	{
		entries++
		flags = $0; sub(/[0-9].*$/, "", flags)
		rest = substr($0, length(flags) + 1)
		gsub(/ /, "", flags)
		if (blank || !match(rest, /^[0-9]+ [A-Z][a-z][a-z] [A-Z][a-z][a-z] [0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9] [^ ]+ [0-9]+ /)) {
			bad("unknown line in the listing: " $0)
			next
		}
		name = substr(rest, RLENGTH + 1)
		if (name == "META-INF/MANIFEST.MF" && flags ~ /^sk?$/) next
		if (flags == "" && name ~ /^META-INF\/[^\/]+\.SF$/) {
			sf++; sfbase = name; sub(/\.SF$/, "", sfbase)
		} else if (flags == "" && name ~ /^META-INF\/[^\/]+\.(RSA|DSA|EC)$/) {
			block++; blockbase = name; sub(/\.[A-Z]+$/, "", blockbase)
		} else if (flags == "" && name ~ /\/$/ && rest ~ /^0 /) {
			next
		} else if (flags ~ /^smk?$/) {
			signed++
		} else {
			bad("entry is not signed: " name)
		}
	}
	END {
		if (!legend) bad("the listing has no legend")
		if (!signed) bad("the listing has no signed entry")
		if (sf != 1 || block != 1 || sfbase != blockbase)
			bad("expected the signature files of one signer, found " sf + 0 " .SF and " block + 0 " signature blocks")
	}
' "$work/jarsigner.txt" > "$work/refused.txt" || fail "could not read the jarsigner listing of $aab"
[ ! -s "$work/refused.txt" ] \
	|| { cat "$work/refused.txt" >&2; fail "not every entry of $aab is signed by one signer"; }

# keytool prints "Signer #<n>:" for each signer, an empty line, and then its
# chain: "Certificate #1:" is the signer's own certificate, the later ones
# issued it. After "Timestamp:" come the timestamp authority's certificates.
# Only the first certificate's digest identifies the signer.
# keytool prints a line break in a certificate name as it is, so a name could
# hold a digest line of its own. Such a name is always in quotes: the Owner
# and Issuer lines must close every quote they open, so the lines after them
# are keytool's. The labels are translated, hence the fixed language.
keytool -J-Duser.language=en -printcert -jarfile "$aab" > "$work/certs.txt" 2>&1 \
	|| { cat "$work/certs.txt" >&2; fail "keytool -printcert failed for $aab"; }
LC_ALL=C awk '
	function name_line(label, rest) {
		if (index($0, label) != 1) return 0
		rest = $0
		gsub(/\\./, "", rest)
		return gsub(/"/, "", rest) % 2 == 0
	}
	/^Signer #[0-9]+:$/ { step = signers++ ? "" : "chain"; next }
	step == "chain" && /^$/ { next }
	step == "chain" { step = $0 == "Certificate #1:" ? "owner" : ""; next }
	step == "owner" { step = name_line("Owner: ") ? "issuer" : ""; next }
	step == "issuer" { step = name_line("Issuer: ") ? "digest" : ""; next }
	/^(Certificate #[0-9]+|Timestamp):$/ { step = ""; next }
	step == "digest" && $1 == "SHA256:" { digest = $2; gsub(":", "", digest); step = "" }
	END { print signers + 0; print tolower(digest) }
' "$work/certs.txt" > "$work/signer.txt" || fail "could not read the certificates of $aab"
{ read -r count && read -r signer; } < "$work/signer.txt" || fail "could not read the certificates of $aab"
[ "$count" = 1 ] \
	|| { cat "$work/certs.txt" >&2; fail "expected exactly one signer in $aab, found $count"; }
[[ "$signer" =~ ^[0-9a-f]{64}$ ]] \
	|| { cat "$work/certs.txt" >&2; fail "signer certificate SHA-256 of $aab is not 64 hex digits: '$signer'"; }

printf 'versionCode=%s\nsigner=%s\n' "$code" "$signer"
