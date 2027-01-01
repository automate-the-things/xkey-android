#!/usr/bin/env bash
# Tests scripts/ci-codeql-bundle.sh against a stub curl: no network. `make ci-codeql-bundle-test`.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "${T:?}"' EXIT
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
not() { ! "$@"; }
says() { grep -qF -- "$1" "${T}/err"; }

# The script and the download helper it calls, unchanged, beside pins of a small archive.
REPO=${T}/repo
mkdir -p "${REPO}/scripts" "${REPO}/build/docker/devcontainer" "${T}/bin"
cp "${ROOT}/scripts/ci-codeql-bundle.sh" "${REPO}/scripts/"
cp "${ROOT}/build/docker/devcontainer/fetch.sh" "${REPO}/build/docker/devcontainer/"
URL=https://github.com/dsp-testing/codeql-cli-nightlies/releases/download/codeql-bundle-9/bundle.tar.zst
echo 'a bundle' > "${T:?}/bundle"
SUM=$(sha256sum < "${T}/bundle" | cut -d' ' -f1)

# pins <sha256>: the pins of the small archive; no CODEQL_BUNDLE_SHA256 line for ''.
pins() {
	{
		echo CODEQL_BUNDLE_TAG=codeql-bundle-9
		echo CODEQL_BUNDLE_ARCHIVE=bundle.tar.zst
		[ -z "$1" ] || echo "CODEQL_BUNDLE_SHA256=$1"
	} > "${T:?}/repo/scripts/tool-pins.sh"
}

# The release answers with STUB_BODY. Without one every address fails, and the
# download leaves the part that came.
cat > "${T:?}/bin/curl" << 'EOF'
#!/usr/bin/env bash
out='' url=''
while [ $# -gt 0 ]; do
	case $1 in
		-o | --output) out=$2; shift 2 ;;
		https://*) url=$1; shift ;;
		*) shift ;;
	esac
done
echo "${url}" >> "${STUB_CALLS}"
if [ -z "${STUB_BODY}" ]; then
	[ -z "${out}" ] || echo part > "${out}"
	exit 22
fi
cp "${STUB_BODY}" "${out}"
EOF
chmod +x "${T}/bin/curl"

# run <file the release holds, or ''>: a run into a folder that holds an older
# file of the archive's name. Path to out, text to err, exit code to rc.
run() {
	rm -rf "${T:?}/dest"
	mkdir -p "${T}/dest"
	echo old > "${T:?}/dest/bundle.tar.zst"
	: > "${T:?}/calls"
	rc=0
	PATH="${T}/bin:${PATH}" STUB_BODY="$1" STUB_CALLS="${T}/calls" \
		"${REPO}/scripts/ci-codeql-bundle.sh" "${T}/dest" > "${T:?}/out" 2> "${T:?}/err" < /dev/null || rc=$?
}

pins "${SUM}"
run "${T}/bundle"
check "the pinned archive passes" eq "${rc}" 0
check "its path is the only output" eq "$(cat "${T}/out")" "${T}/dest/bundle.tar.zst"
check "the path holds the archive" cmp -s "${T}/bundle" "${T}/dest/bundle.tar.zst"
check "it comes from the pinned release" eq "$(cat "${T}/calls")" "${URL}"

echo 'another bundle' > "${T:?}/other"
run "${T}/other"
check "another archive fails" eq "${rc}" 1
check "another archive is deleted" eq "$(ls "${T}/dest")" ""
check "another archive prints no path" eq "$(cat "${T}/out")" ""
check "the error names both sums" says "expected ${SUM}, got $(sha256sum < "${T}/other" | cut -d' ' -f1)"

run ''
check "a failed download fails" eq "${rc}" 1
check "a failed download leaves no file" eq "$(ls "${T}/dest")" ""
check "a failed download prints no path" eq "$(cat "${T}/out")" ""
check "the error names the address" says "${URL} could not be downloaded"

for sum in '' "${SUM%?}"; do
	pins "${sum}"
	run "${T}/bundle"
	check "the pin '${sum}' fails" eq "${rc}" 1
	check "the pin '${sum}' prints no path" eq "$(cat "${T}/out")" ""
	check "the pin '${sum}' downloads nothing" not test -s "${T}/calls"
done

[ "${FAILED}" = 0 ] || exit 1
echo "ci-codeql-bundle-test: ok"
