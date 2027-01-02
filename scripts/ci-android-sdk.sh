#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# ci-android-sdk.sh <dest>: gives a CI job outside the toolchain image the
# Android SDK that scripts/tool-pins.sh pins, the NDK and CMake included, and
# prints its path, the only line on stdout.
#
# Hit: the published toolchain image, pulled by digest
# (scripts/ci-image-cache.sh pull), holds the SDK its build compared with the
# pinned archives; the SDK is copied out to <dest>, which must not exist yet,
# and nothing is downloaded from Google.
# Miss (the image of this content is not published yet, or no registry): the
# runner's own SDK at $ANDROID_HOME gets the pinned packages. Its sdkmanager
# installs the platform and the build tools, which are then compared with their
# archives; the NDK and CMake are unpacked from theirs. Every archive is
# checked against its SHA-256 (build/docker/devcontainer/fetch.sh).
# Both ways end in one version check against scripts/tool-pins.sh; a difference
# is an error, never a miss.
#
# Environment: GHCR_TOKEN (the job's token, packages: read) and IMAGE_ID_DIR as
# ci-image-cache.sh reads them; ANDROID_HOME for a miss.
# Tested by scripts/ci-android-sdk-test.sh.
set -euo pipefail

# Only the path goes to stdout (3); what every command here prints goes to stderr.
exec 3>&1 1>&2

die() { echo "ci-android-sdk: $*" >&2; exit 1; }

[ $# -eq 1 ] && [ -n "$1" ] || die "usage: ci-android-sdk.sh <dest>"
case $1 in /*) dest=$1 ;; *) dest=$PWD/$1 ;; esac
[ ! -e "$dest" ] || die "$dest exists already"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
# shellcheck source=scripts/tool-pins.sh
. scripts/tool-pins.sh
# The platform's revision is in its archive's name: platform-37.0_r02.zip is
# revision 2, and 2 is what its source.properties says.
[[ $ANDROID_PLATFORM_ARCHIVE =~ _r0*([1-9][0-9]*)\.zip$ ]] \
  || die "scripts/tool-pins.sh: ANDROID_PLATFORM_ARCHIVE=$ANDROID_PLATFORM_ARCHIVE names no revision (_r<number>.zip)"
platform_revision=${BASH_REMATCH[1]}

work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/ci-android-sdk.XXXXXX")
container=''
cleanup() {
  [ -z "$container" ] || docker rm -f "$container" > /dev/null || true
  rm -rf "${work:?}"
}
trap cleanup EXIT

# revision <folder>: the Pkg.Revision its source.properties names.
revision() { sed -n 's/^Pkg\.Revision *= *//p' "$1/source.properties" 2> /dev/null || true; }

# check_versions <sdk>: the SDK holds the versions scripts/tool-pins.sh names.
check_versions() {
  local sdk=$1 got
  got=$(revision "$sdk/ndk/$ANDROID_NDK")
  [ "$got" = "$ANDROID_NDK" ] || die "the NDK in $sdk is '${got:-missing}', scripts/tool-pins.sh pins $ANDROID_NDK"
  got=$(revision "$sdk/cmake/$ANDROID_CMAKE")
  [ "$got" = "$ANDROID_CMAKE" ] || die "CMake in $sdk is '${got:-missing}', scripts/tool-pins.sh pins $ANDROID_CMAKE"
  got=$(revision "$sdk/platforms/$ANDROID_PLATFORM")
  [ "$got" = "$platform_revision" ] \
    || die "the platform $ANDROID_PLATFORM in $sdk is revision '${got:-missing}', scripts/tool-pins.sh pins $platform_revision"
  got=$(revision "$sdk/build-tools/$ANDROID_BUILD_TOOLS")
  [ "$got" = "$ANDROID_BUILD_TOOLS" ] \
    || die "the build tools $ANDROID_BUILD_TOOLS in $sdk are revision '${got:-missing}', scripts/tool-pins.sh pins $ANDROID_BUILD_TOOLS"
}

# from_image <held>: copies the SDK out of the image the pull took. The image's
# tag goes with it unless the daemon <held> it before: the job needs the disk.
from_image() {
  local held=$1 image=$tag
  [ ! -s "$IMAGE_ID_DIR/toolchain.iid" ] || image=$(cat "$IMAGE_ID_DIR/toolchain.iid")
  container=$(docker create "$image") || die "docker create of $image failed"
  mkdir -p "$(dirname "$dest")"
  docker cp "$container:/opt/android-sdk" "$dest" || die "the copy of /opt/android-sdk out of $image failed"
  docker rm -f "$container" > /dev/null
  container=''
  [ "$held" = true ] || docker image rm "$tag" > /dev/null || echo "ci-android-sdk: $tag stays on the daemon"
}

# sdkmanager <args...>: at most three tries of ten minutes each; every try can
# read the answers to the licence questions from the start.
sdkmanager() {
  local try
  printf 'y\n%.0s' $(seq 1 30) > "${work:?}/answers"
  for try in 1 2 3; do
    if timeout 600 "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" "$@" < "$work/answers"; then return 0; fi
    echo "ci-android-sdk: sdkmanager failed (try $try of 3)"
    sleep "${CI_SDK_RETRY_WAIT:-10}"
  done
  die "sdkmanager $* failed"
}

# unpack <archive> <sha256>: the archive's files, checked, in $work/pkg.
unpack() {
  rm -rf "${work:?}/pkg"
  build/docker/devcontainer/fetch.sh "https://dl.google.com/android/repository/$1" "$work/pkg.zip" "$2" \
    || die "$1 could not be downloaded, or is not the archive scripts/tool-pins.sh pins"
  unzip -q "$work/pkg.zip" -d "$work/pkg"
  rm -f "${work:?}/pkg.zip"
}

# As in the Dockerfile's fetch stage, the archives of the platform, the build
# tools and the NDK hold one folder, that of CMake holds the files themselves.
from_archives() {
  local sdk=${ANDROID_HOME:?ci-android-sdk: ANDROID_HOME names no SDK to install into}
  sdkmanager --licenses > /dev/null
  sdkmanager "platforms;$ANDROID_PLATFORM" "build-tools;$ANDROID_BUILD_TOOLS"
  unpack "$ANDROID_PLATFORM_ARCHIVE" "$ANDROID_PLATFORM_SHA256"
  diff -r -x package.xml -x .installer "$work"/pkg/* "$sdk/platforms/$ANDROID_PLATFORM" \
    || die "the installed platforms/$ANDROID_PLATFORM is not the pinned $ANDROID_PLATFORM_ARCHIVE"
  unpack "$ANDROID_BUILD_TOOLS_ARCHIVE" "$ANDROID_BUILD_TOOLS_SHA256"
  diff -r -x package.xml -x .installer "$work"/pkg/* "$sdk/build-tools/$ANDROID_BUILD_TOOLS" \
    || die "the installed build-tools/$ANDROID_BUILD_TOOLS is not the pinned $ANDROID_BUILD_TOOLS_ARCHIVE"
  # The pinned files replace a copy the runner image may bring.
  rm -rf "${sdk:?}/ndk/${ANDROID_NDK:?}" "${sdk:?}/cmake/${ANDROID_CMAKE:?}"
  mkdir -p "$sdk/ndk" "$sdk/cmake"
  unpack "$ANDROID_NDK_ARCHIVE" "$ANDROID_NDK_SHA256"
  mv "${work:?}"/pkg/* "${sdk:?}/ndk/${ANDROID_NDK:?}"
  unpack "$ANDROID_CMAKE_ARCHIVE" "$ANDROID_CMAKE_SHA256"
  mv "${work:?}/pkg" "${sdk:?}/cmake/${ANDROID_CMAKE:?}"
}

export IMAGE_ID_DIR=${IMAGE_ID_DIR:-$work/image-ids}
rm -f "${IMAGE_ID_DIR:?}/toolchain.iid"
tag=$(make -s toolchain-image) || die "make -s toolchain-image failed"
held=false
! docker image inspect "$tag" > /dev/null 2>&1 || held=true
rc=0
scripts/ci-image-cache.sh pull toolchain || rc=$?
case $rc in
  0)
    from_image "$held"
    sdk=$dest
    ;;
  1)
    echo "ci-android-sdk: no published toolchain image for this checkout; installing the pinned packages into the runner's SDK"
    from_archives
    sdk=$ANDROID_HOME
    ;;
  *) die "scripts/ci-image-cache.sh pull failed (exit $rc)" ;;
esac
check_versions "$sdk"
echo "ci-android-sdk: NDK $ANDROID_NDK, CMake $ANDROID_CMAKE, $ANDROID_PLATFORM and build tools $ANDROID_BUILD_TOOLS in $sdk"
printf '%s\n' "$sdk" >&3
