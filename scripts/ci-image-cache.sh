#!/usr/bin/env bash
# ci-image-cache.sh v5 (ci-template v1.77, adapted to this Android repository):
# the toolchain image cache on github.com is ghcr.io, under the repository:
# ghcr.io/<owner>/<repo>/toolchain:<hash>-main (lower case), where <hash> is
# the content hash `make -s toolchain-image` puts in its tag (a pull request
# run's tag is pr-<hash>; the prefix is dropped, so main's image serves it).
#
#   ci-image-cache.sh pull                 before a job builds the toolchain
#                                          image: resolve the tag to its digest,
#                                          pull BY DIGEST and tag it as
#                                          `make -s toolchain-image`
#   ci-image-cache.sh publish [make args]  toolchain-image.yml only, on main:
#                                          build, scan and push the toolchain
#                                          image when ghcr.io lacks its hash
#
# pull exits 0 when the daemon holds the toolchain tag after it, and 1 on a
# miss, an unreachable registry, no GHCR_TOKEN, or a trusted run
# (IMAGE_FRESH=true builds every image it uses from its own inputs, so it
# never takes a pulled one); the caller then builds the image as before, so
# no job goes red on the cache. publish logs in with the workflow's
# GITHUB_TOKEN (packages: write), passed as GHCR_TOKEN; pull uses the job's
# GITHUB_TOKEN (packages: read). The token reaches docker and curl on stdin
# only, never a command line. Before the push, publish scans the image with
# the pinned trivy (scripts/install-trivy.sh; a fixed CRITICAL or HIGH
# finding refuses the push) and refuses an image whose history or config
# carries a private address. Off github.com there is no registry cache here:
# pull misses and publish refuses.
set -euo pipefail

die() { echo "ci-image-cache: $*" >&2; exit 1; }

# A private (RFC 1918) address in the image's history or config.
private_address() {
  local img=$1
  { docker image history --no-trunc --format '{{.CreatedBy}}' "$img"
    docker image inspect --format '{{json .Config}}' "$img"
  } | grep -Eq '(^|[^0-9.])(10\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)'
}

ghcr() {
  local local_tag repo path hash tag ref cfg tok digest
  local_tag=$(make -s toolchain-image) || die "make -s toolchain-image failed"
  case $local_tag in
    *:*) ;;
    *) die "make -s toolchain-image printed '$local_tag', not <name>:<tag>" ;;
  esac
  repo=${GITHUB_REPOSITORY:-}
  [ -n "$repo" ] || die "GITHUB_REPOSITORY is not set"
  path="$(printf '%s' "$repo" | tr '[:upper:]' '[:lower:]')/toolchain"
  hash=${local_tag##*:}
  hash=${hash#pr-}
  tag="$hash-main"
  ref="ghcr.io/$path:$tag"
  cfg=$(mktemp -d)
  trap 'rm -f "$cfg/config.json"; rm -rf "$cfg/trivy"; rm -f "$cfg/toolchain-image.tar"; rmdir "$cfg" 2>/dev/null || true' EXIT
  case ${1:-} in
    pull)
      if [ "${IMAGE_FRESH:-false}" = true ]; then
        echo "ci-image-cache: IMAGE_FRESH=true; this trusted run builds its own toolchain image"
        exit 1
      fi
      if docker image inspect "$local_tag" >/dev/null 2>&1; then
        echo "ci-image-cache: the daemon holds $local_tag; no pull"
        exit 0
      fi
      if [ -z "${GHCR_TOKEN:-}" ]; then
        echo "ci-image-cache: no GHCR_TOKEN (the job's GITHUB_TOKEN); the job builds $local_tag"
        exit 1
      fi
      # The registry's pull token for this path, from the job token on stdin.
      tok=$(printf 'user = "x-access-token:%s"\n' "$GHCR_TOKEN" \
        | curl -fsS --max-time 20 -K - "https://ghcr.io/token?scope=repository:$path:pull" 2>/dev/null \
        | sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p') || tok=''
      if [ -z "$tok" ]; then
        echo "ci-image-cache: ghcr.io gave no pull token for $path; the job builds $local_tag"
        exit 1
      fi
      digest=$(printf 'header = "Authorization: Bearer %s"\n' "$tok" \
        | curl -fsSI --max-time 20 -K - \
            -H 'Accept: application/vnd.oci.image.index.v1+json' \
            -H 'Accept: application/vnd.docker.distribution.manifest.list.v2+json' \
            -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
            -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
            "https://ghcr.io/v2/$path/manifests/$tag" 2>/dev/null \
        | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest:[[:space:]]*//p') || digest=''
      unset tok
      case $digest in
        sha256:[0-9a-f]*) [ ${#digest} = 71 ] || digest='' ;;
        *) digest='' ;;
      esac
      if [ -z "$digest" ]; then
        echo "ci-image-cache: $ref is not in ghcr.io (or the lookup failed); the job builds $local_tag"
        exit 1
      fi
      printf '%s' "$GHCR_TOKEN" | DOCKER_CONFIG=$cfg docker login ghcr.io -u x-access-token --password-stdin >/dev/null 2>&1 \
        || { echo "ci-image-cache: the ghcr.io login failed; the job builds $local_tag"; exit 1; }
      if ! DOCKER_CONFIG=$cfg docker pull -q "ghcr.io/$path@$digest" >/dev/null 2>&1; then
        echo "ci-image-cache: the pull of ghcr.io/$path@$digest failed; the job builds $local_tag"
        exit 1
      fi
      docker tag "ghcr.io/$path@$digest" "$local_tag"
      docker image rm "ghcr.io/$path@$digest" >/dev/null 2>&1 || true   # untags only
      echo "ci-image-cache: pulled ghcr.io/$path@$digest ($tag) as $local_tag"
      exit 0
      ;;
    publish)
      shift
      [ "${GITHUB_EVENT_NAME:-}" = push ] || [ "${GITHUB_EVENT_NAME:-}" = workflow_dispatch ] \
        || die "publish runs on a push to main or a dispatch on main only"
      [ "${GITHUB_REF:-}" = refs/heads/main ] || die "publish runs on main only"
      [ -n "${GHCR_TOKEN:-}" ] || die "GHCR_TOKEN is not set (toolchain-image.yml passes the workflow GITHUB_TOKEN)"
      printf '%s' "$GHCR_TOKEN" | DOCKER_CONFIG=$cfg docker login ghcr.io -u x-access-token --password-stdin >/dev/null
      if DOCKER_CONFIG=$cfg docker manifest inspect "$ref" >/dev/null 2>&1; then
        echo "ci-image-cache: ghcr.io holds $ref; nothing to publish"
        exit 0
      fi
      make docker-build-toolchain "$@"
      local id tar=$cfg/toolchain-image.tar
      id=$(make -s toolchain-image-id "$@") || die "make -s toolchain-image-id failed"
      docker tag "$id" "$ref"
      docker save -o "$tar" "$ref"
      mkdir -p "$cfg/trivy"
      scripts/install-trivy.sh "$cfg/trivy" >/dev/null
      if ! "$cfg/trivy/trivy" image --quiet --input "$tar" --ignore-unfixed --severity CRITICAL,HIGH --exit-code 1; then
        docker image rm "$ref" >/dev/null 2>&1 || true
        die "trivy image found a fixed CRITICAL or HIGH vulnerability in $local_tag; refusing the push"
      fi
      rm -f "$tar"
      if private_address "$ref"; then
        docker image rm "$ref" >/dev/null 2>&1 || true
        die "$local_tag carries a private address in its history or config; refusing the push"
      fi
      DOCKER_CONFIG=$cfg docker push -q "$ref" >/dev/null
      digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$ref" 2>/dev/null || echo unknown)
      docker image rm "$ref" >/dev/null 2>&1 || true
      echo "ci-image-cache: published $local_tag as $digest"
      echo "::notice title=toolchain-image::$digest"
      exit 0
      ;;
    *)
      die "usage: ci-image-cache.sh pull | publish [make args]"
      ;;
  esac
}

case ${GITHUB_SERVER_URL:-} in
  https://github.com) ghcr "$@" ;;
esac
case ${1:-} in
  pull) echo "ci-image-cache: no registry cache off github.com; the job builds the toolchain image"; exit 1 ;;
  publish) die "publish runs on github.com only" ;;
  *) die "usage: ci-image-cache.sh pull | publish [make args]" ;;
esac
