#!/usr/bin/env bash
# Tests scripts/ci-android-sdk.sh against a stub docker, make, sdkmanager, curl and unzip: no daemon, no network. `make ci-android-sdk-test`.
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
logged() { grep -qF -- "$1" "${T}/calls"; }

# The script and the two it calls, unchanged, beside pins of small archives.
REPO=${T}/repo
mkdir -p "${REPO}/scripts" "${REPO}/build/docker/devcontainer" "${T}/bin" "${T}/archives"
cp "${ROOT}/scripts/ci-android-sdk.sh" "${ROOT}/scripts/ci-image-cache.sh" "${REPO}/scripts/"
cp "${ROOT}/build/docker/devcontainer/fetch.sh" "${REPO}/build/docker/devcontainer/"

# package <folder> <version>: files such as an SDK package of that version holds.
package() {
	mkdir -p "$1"
	printf 'Pkg.Desc = test\nPkg.Revision = %s\n' "$2" > "${1:?}/source.properties"
	echo "content $2" > "${1:?}/file"
}
# sdk <folder> <ndk version>: a whole SDK, its NDK folder named 9.1 whatever it holds.
sdk() {
	package "$1/platforms/android-9" 1
	package "$1/build-tools/9.0" 9.0
	package "$1/ndk/9.1" "$2"
	package "$1/cmake/9.2" 9.2
}
# archive <name> <folder> <entry>: a stand-in for a zip file, which the stub unzip unpacks.
archive() {
	tar -C "$2" -cf "${T:?}/archives/$1" "$3"
	sha256sum "${T}/archives/$1" | cut -d' ' -f1
}
sdk "${T}/image-sdk" 9.1
sdk "${T}/old-sdk" 8.0
package "${T}/src/platform/android-9" 1
package "${T}/src/tools/android-9" 9.0
package "${T}/src/ndk/android-ndk-r9" 9.1
package "${T}/src/cmake" 9.2
{
	echo ANDROID_PLATFORM=android-9
	echo ANDROID_PLATFORM_ARCHIVE=platform.zip
	echo "ANDROID_PLATFORM_SHA256=$(archive platform.zip "${T}/src/platform" android-9)"
	echo ANDROID_BUILD_TOOLS=9.0
	echo ANDROID_BUILD_TOOLS_ARCHIVE=tools.zip
	echo "ANDROID_BUILD_TOOLS_SHA256=$(archive tools.zip "${T}/src/tools" android-9)"
	echo ANDROID_NDK=9.1
	echo ANDROID_NDK_ARCHIVE=ndk.zip
	echo "ANDROID_NDK_SHA256=$(archive ndk.zip "${T}/src/ndk" android-ndk-r9)"
	echo ANDROID_CMAKE=9.2
	echo ANDROID_CMAKE_ARCHIVE=cmake.zip
	echo "ANDROID_CMAKE_SHA256=$(archive cmake.zip "${T}/src/cmake" .)"
} > "${T:?}/repo/scripts/tool-pins.sh"

cat > "${T:?}/bin/make" << 'EOF'
#!/usr/bin/env bash
[ "$*" = "-s toolchain-image" ] || exit 2
echo toolchain:pr-abc
EOF
# The registry answers when STUB_HIT is 1; every other address is a download.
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
case ${url} in
	https://ghcr.io/*) [ "${STUB_HIT}" = 1 ] || exit 22 ;;
esac
case ${url} in
	https://ghcr.io/token*) echo '{"token":"t"}' ;;
	https://ghcr.io/v2/*) printf 'docker-content-digest: sha256:%064d\r\n' 1 ;;
	*)
		echo "download ${url}" >> "${STUB_CALLS}"
		cp "${STUB_ARCHIVES}/${url##*/}" "${out}"
		;;
esac
EOF
# No image is held before the pull; `cp` copies STUB_SDK, or fails without one.
cat > "${T:?}/bin/docker" << 'EOF'
#!/usr/bin/env bash
echo "docker $*" >> "${STUB_CALLS}"
case "$1 ${2:-}" in
	'login '*) cat > /dev/null ;;
	'image inspect') [[ ${*: -1} == *@sha256:* ]] && echo sha256:feed ;;
	'create '*) echo box ;;
	'cp '*) [ -n "${STUB_SDK}" ] && cp -r "${STUB_SDK}" "$3" ;;
esac
EOF
cat > "${T:?}/bin/unzip" << 'EOF'
#!/usr/bin/env bash
[ "$1 $3" = "-q -d" ] || exit 2
mkdir -p "$4"
tar -C "$4" -xf "$2"
EOF

# run <hit 0|1> <sdk the image holds, or ''>: a run on a runner whose SDK holds
# the command line tools only. Its path goes to out, its text to err, its
# exit code to rc, its downloads, docker and sdkmanager calls to calls.
run() {
	local tools=${T}/runner-sdk/cmdline-tools/latest/bin
	rm -rf "${T:?}/runner-sdk" "${T:?}/dest" "${T:?}/tmp"
	mkdir -p "${tools}" "${T}/tmp"
	cat > "${tools:?}/sdkmanager" << 'EOF'
#!/usr/bin/env bash
echo "sdkmanager $*" >> "${STUB_CALLS}"
[ "$*" != --licenses ] || exit 0
[ "$*" = "platforms;android-9 build-tools;9.0" ] || exit 2
mkdir -p "${ANDROID_HOME}/platforms" "${ANDROID_HOME}/build-tools"
cp -r "${STUB_SRC}/platform/android-9" "${ANDROID_HOME}/platforms/android-9"
cp -r "${STUB_SRC}/tools/android-9" "${ANDROID_HOME}/build-tools/9.0"
touch "${ANDROID_HOME}/platforms/android-9/package.xml" "${ANDROID_HOME}/build-tools/9.0/package.xml"
EOF
	chmod +x "${tools}/sdkmanager"
	: > "${T:?}/calls"
	rc=0
	env -u IMAGE_FRESH -u IMAGE_REF -u IMAGE_TAR -u IMAGE_ID_DIR -u CI_CACHE_CLASS \
		PATH="${T}/bin:${PATH}" STUB_HIT="$1" STUB_SDK="$2" STUB_CALLS="${T}/calls" \
		STUB_ARCHIVES="${T}/archives" STUB_SRC="${T}/src" ANDROID_HOME="${T}/runner-sdk" \
		RUNNER_TEMP="${T}/tmp" GHCR_TOKEN=stub GITHUB_REPOSITORY=o/r GITHUB_EVENT_NAME=pull_request \
		GITHUB_SERVER_URL=https://github.com \
		"${REPO}/scripts/ci-android-sdk.sh" "${T}/dest" > "${T:?}/out" 2> "${T:?}/err" < /dev/null || rc=$?
}
chmod +x "${T}/bin/"*

run 1 "${T}/image-sdk"
check "a hit succeeds" eq "${rc}" 0
check "a hit prints the copy's path and nothing else" eq "$(cat "${T}/out")" "${T}/dest"
check "a hit copies the image's SDK" diff -r "${T}/image-sdk" "${T}/dest"
check "a hit downloads nothing" not logged download
check "a hit does not call sdkmanager" not logged sdkmanager
check "a hit copies out of the image the pull recorded" logged "docker create sha256:feed"
check "a hit removes the container" logged "docker rm -f box"
check "a hit removes the image's tag" logged "docker image rm toolchain:pr-abc"
check "a hit leaves no temporary folder" eq "$(ls "${T}/tmp")" ""

run 1 "${T}/old-sdk"
check "another NDK in the image fails" eq "${rc}" 1
check "the error names both versions" says "is '8.0', scripts/tool-pins.sh pins 9.1"
check "another NDK is not a miss" not logged download
check "a failed check prints no path" eq "$(cat "${T}/out")" ""

run 1 ''
check "a failed copy fails" eq "${rc}" 1
check "a failed copy is not a miss" not logged download
check "a failed copy removes the container" logged "docker rm -f box"

run 0 ''
check "a miss succeeds" eq "${rc}" 0
check "a miss prints the runner's SDK" eq "$(cat "${T}/out")" "${T}/runner-sdk"
check "a miss unpacks the pinned NDK" diff -r "${T}/src/ndk/android-ndk-r9" "${T}/runner-sdk/ndk/9.1"
check "a miss unpacks the pinned CMake" diff -r "${T}/src/cmake" "${T}/runner-sdk/cmake/9.2"
for name in platform tools ndk cmake; do
	check "a miss takes ${name}.zip from the SDK repository" logged "download https://dl.google.com/android/repository/${name}.zip"
done
check "a miss creates no container" not logged "docker create"
check "a miss leaves no temporary folder" eq "$(ls "${T}/tmp")" ""

for name in platform tools ndk cmake; do
	cp "${T}/archives/${name}.zip" "${T:?}/kept"
	echo changed >> "${T:?}/archives/${name}.zip"
	run 0 ''
	check "a miss with a changed ${name}.zip fails" eq "${rc}" 1
	check "the error names ${name}.zip" says "ci-android-sdk: ${name}.zip could not be downloaded, or is not the archive"
	cp "${T}/kept" "${T:?}/archives/${name}.zip"
done

echo 'content of another build' > "${T:?}/src/tools/android-9/file"
run 0 ''
check "installed build tools that differ from their archive fail" eq "${rc}" 1
check "the error names the build tools" says "the installed build-tools/9.0 is not the pinned tools.zip"

[ "${FAILED}" = 0 ] || exit 1
echo "ci-android-sdk-test: ok"
