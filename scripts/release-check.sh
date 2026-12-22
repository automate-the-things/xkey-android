#!/usr/bin/env bash
# Build a release APK and App Bundle with a throwaway key and verify their single signer, the bundle with bundletool. Exit 0 ok, 1 failed (or guard refused under RELEASE_CHECK_OMIT), 2 guard broken.
set -euo pipefail

cd "$(dirname "$0")/.."
root=$(pwd)
# shellcheck source=scripts/tool-pins.sh
. scripts/tool-pins.sh

fail() { echo "release-check: $*" >&2; exit 1; }

# keystore.properties wins over the environment key by key, so the build
# would not be signed with the throwaway key.
[ ! -e keystore.properties ] \
	|| fail "keystore.properties exists at the repository root and would override the throwaway key; move it aside first"

command -v keytool > /dev/null || fail "keytool not found on PATH (it ships with the JDK)"
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
apksigner=${APKSIGNER:-${sdk:+$sdk/build-tools/$ANDROID_BUILD_TOOLS/apksigner}}
[ -n "$apksigner" ] && [ -x "$apksigner" ] \
	|| fail "apksigner not found (APKSIGNER=${APKSIGNER:-unset}, ANDROID_HOME/ANDROID_SDK_ROOT=${sdk:-unset}, build-tools $ANDROID_BUILD_TOOLS)"

command -v jarsigner > /dev/null || fail "jarsigner not found on PATH (it ships with the JDK)"

# The release's version: the bundle tasks refuse to run without it.
tag=${RELEASE_CHECK_TAG:-v0.1.1-alpha}
version=$(scripts/release-version.sh "$tag") || fail "scripts/release-version.sh refused RELEASE_CHECK_TAG=$tag"
version_name=$(printf '%s\n' "$version" | awk -F= '$1 == "versionName" { print $2 }')
version_code=$(printf '%s\n' "$version" | awk -F= '$1 == "versionCode" { print $2 }')
[ -n "$version_name" ] && [ -n "$version_code" ] || fail "no versionName/versionCode for $tag: $version"

# bundletool: BUNDLETOOL (a jar) if set, else the pinned release, fetched once
# into build/release-check-tools/ and checked against its SHA-256 each run.
bundletool=${BUNDLETOOL:-$root/build/release-check-tools/bundletool-all-$BUNDLETOOL_VERSION.jar}
if [ -z "${BUNDLETOOL:-}" ]; then
	if [ ! -f "$bundletool" ]; then
		mkdir -p "$(dirname "$bundletool")"
		build/docker/devcontainer/fetch.sh \
			"https://github.com/google/bundletool/releases/download/$BUNDLETOOL_VERSION/bundletool-all-$BUNDLETOOL_VERSION.jar" \
			"$bundletool.part" "$BUNDLETOOL_SHA256" \
			|| { rm -f "$bundletool.part"; fail "could not download bundletool $BUNDLETOOL_VERSION"; }
		mv "$bundletool.part" "$bundletool"
	fi
	[ "$(sha256sum "$bundletool" | cut -d' ' -f1)" = "$BUNDLETOOL_SHA256" ] \
		|| { rm -f "$bundletool"; fail "$bundletool does not match BUNDLETOOL_SHA256 (scripts/tool-pins.sh); removed it, run again"; }
fi
[ -f "$bundletool" ] || fail "bundletool jar not found: $bundletool"

out=$root/build/release-check
keystore=$out/throwaway.p12
alias=xkey-release-check
rm -rf "$out"
mkdir -p "$out"
trap 'rm -f "$keystore" "$out/throwaway.der"' EXIT

# PKCS12 keeps one password for the store and the key.
password=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')
keytool -genkeypair -noprompt -storetype PKCS12 -keystore "$keystore" \
	-storepass "$password" -keypass "$password" -alias "$alias" \
	-keyalg RSA -keysize 2048 -validity 1 \
	-dname "CN=xKey release-check throwaway" > "$out/keytool.log" 2>&1 \
	|| { cat "$out/keytool.log" >&2; fail "keytool -genkeypair failed"; }
keytool -exportcert -keystore "$keystore" -storepass "$password" -alias "$alias" \
	-file "$out/throwaway.der" > /dev/null 2>&1 || fail "keytool -exportcert failed"
expected=$(sha256sum "$out/throwaway.der" | cut -d' ' -f1)

export XKEY_KEYSTORE_FILE=$keystore
export XKEY_KEYSTORE_PASSWORD=$password
export XKEY_KEY_ALIAS=$alias
export XKEY_KEY_PASSWORD=$password
version_args=(-Pxkey.versionName="$version_name" -Pxkey.versionCode="$version_code")
# The guard's message (app/build.gradle.kts, the release task doFirst).
guard="Release signing is not configured."
if [ -n "${RELEASE_CHECK_OMIT:-}" ]; then
	case "$RELEASE_CHECK_OMIT" in
		XKEY_KEYSTORE_FILE | XKEY_KEYSTORE_PASSWORD | XKEY_KEY_ALIAS | XKEY_KEY_PASSWORD) ;;
		VERSION) guard="Release version is not set." ;;
		*) fail "RELEASE_CHECK_OMIT=$RELEASE_CHECK_OMIT is not VERSION or one of the four XKEY_* variables" ;;
	esac
	echo "release-check: building without $RELEASE_CHECK_OMIT (RELEASE_CHECK_OMIT)"
	if [ "$RELEASE_CHECK_OMIT" = VERSION ]; then
		version_args=()
	else
		unset "$RELEASE_CHECK_OMIT"
	fi
fi

apk=app/build/outputs/apk/release/app-release.apk
aab=app/build/outputs/bundle/release/app-release.aab
# Every release artifact, signed or not, so a refused build can be checked to
# have left none (the guard runs before anything is packaged or signed).
rm -rf app/build/outputs/apk/release app/build/outputs/bundle/release
set +e
# shellcheck disable=SC2086 # GRADLE may carry flags (--offline)
${GRADLE:-./gradlew} assembleRelease bundleRelease "${version_args[@]}" 2>&1 | tee "$out/gradle.log"
status=${PIPESTATUS[0]}
set -e

if [ -n "${RELEASE_CHECK_OMIT:-}" ]; then
	broken() { echo "release-check: GUARD BROKEN: $*" >&2; exit 2; }
	[ "$status" -ne 0 ] \
		|| broken "the release build succeeded without $RELEASE_CHECK_OMIT: the release guard did not refuse it"
	[[ $(< "$out/gradle.log") == *"$guard"* ]] \
		|| broken "the release build failed without $RELEASE_CHECK_OMIT, but not with the release guard's \"$guard\" (see $out/gradle.log)"
	left=$(find app/build/outputs/apk/release app/build/outputs/bundle/release -type f \( -name '*.apk' -o -name '*.aab' \) 2> /dev/null || true)
	if [ "$RELEASE_CHECK_OMIT" = VERSION ]; then
		# Signing is configured, so only the bundle is refused.
		[ ! -e "$aab" ] || broken "$aab exists after the build was refused without $RELEASE_CHECK_OMIT"
	else
		[ -z "$left" ] || broken "release artifacts exist after the build was refused without $RELEASE_CHECK_OMIT: $left"
	fi
	echo "release-check: release build refused without $RELEASE_CHECK_OMIT, as the guard requires" >&2
	exit 1
fi

[ "$status" -eq 0 ] || fail "assembleRelease bundleRelease failed (exit $status)"
[ -f "$apk" ] || fail "$apk was not built"
[ -f "$aab" ] || fail "$aab was not built"

"$apksigner" verify --print-certs "$apk" > "$out/apksigner.txt" 2>&1 \
	|| { cat "$out/apksigner.txt" >&2; fail "apksigner verify failed for $apk"; }
signers=$(awk '/^Signer #[0-9]+ certificate SHA-256 digest:/ { print $NF }' "$out/apksigner.txt")
[ "$(printf '%s\n' "$signers" | awk 'NF' | wc -l)" -eq 1 ] \
	|| { cat "$out/apksigner.txt" >&2; fail "expected exactly one signer in $apk"; }
[ "$signers" = "$expected" ] \
	|| fail "$apk is signed by certificate $signers, not the throwaway $expected"

java -jar "$bundletool" validate --bundle="$aab" > "$out/bundletool-validate.txt" 2>&1 \
	|| { cat "$out/bundletool-validate.txt" >&2; fail "bundletool validate failed for $aab"; }
code=$(java -jar "$bundletool" dump manifest --bundle="$aab" --xpath=/manifest/@android:versionCode 2> "$out/bundletool-dump.err") \
	|| { cat "$out/bundletool-dump.err" >&2; fail "bundletool dump manifest failed for $aab"; }
[ "$code" = "$version_code" ] \
	|| fail "$aab has versionCode '$code', not $version_code from $tag"

# An App Bundle is JAR-signed (v1): jarsigner checks every entry, and the
# signer's certificate must be the throwaway one.
# Not -strict: bundletool writes META-INF/MANIFEST.MF after the entries, and
# -strict turns the resulting "signed in JarFile but not in JarInputStream"
# warnings into a failure. Without -strict an unsigned jar also exits 0, so
# the "jar verified." line is required.
jarsigner -verify "$aab" > "$out/jarsigner.txt" 2>&1 \
	|| { cat "$out/jarsigner.txt" >&2; fail "jarsigner -verify failed for $aab"; }
[ "$(awk '$0 == "jar verified." { n++ } END { print n + 0 }' "$out/jarsigner.txt")" = 1 ] \
	|| { cat "$out/jarsigner.txt" >&2; fail "jarsigner did not verify $aab (unsigned or partly signed)"; }
keytool -printcert -jarfile "$aab" > "$out/aab-certs.txt" 2>&1 \
	|| { cat "$out/aab-certs.txt" >&2; fail "keytool -printcert failed for $aab"; }
bundle_signers=$(awk '/SHA256:/ { gsub(":", "", $2); print tolower($2) }' "$out/aab-certs.txt")
[ "$(printf '%s\n' "$bundle_signers" | awk 'NF' | wc -l)" -eq 1 ] \
	|| { cat "$out/aab-certs.txt" >&2; fail "expected exactly one signer in $aab"; }
[ "$bundle_signers" = "$expected" ] \
	|| fail "$aab is signed by certificate $bundle_signers, not the throwaway $expected"

echo "release-check: $apk and $aab (versionCode $code, $tag) verify, signed by the throwaway certificate $expected"
