#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# ci-image-cache.sh v8 (ci-template v1.85.3, adapted to this Android
# repository): `save` runs scripts/ci-image-history.sh (v2) on the image
# before it writes the hand-off file, as publish does before every push: a
# workflow artifact of a public repository is a publication. Every image
# the script lets leave the runner, by push or by artifact, is checked on
# every runner kind.
# ci-image-cache.sh v7 (ci-template v1.85.2): adds `hash`; a ghcr.io
# publish retries a refused push (4 tries, 30 s apart: CI_PUBLISH_TRIES,
# CI_PUBLISH_WAIT) and then fails naming the package; every failure path
# exits with its own message (cfg is not a function local the EXIT trap
# outlives).
# ci-image-cache.sh v6 (ci-template v1.85.0, adapted to this Android
# repository): an image is built at most once per run. On github.com:
#   resolve [toolchain]     read-only: prints the digest reference of main's
#                           `<hash>-main` for this content hash, or exits 1;
#                           no Docker daemon needed (preflight resolves once
#                           per run). A trusted run (IMAGE_FRESH=true) never
#                           takes a published image, so it always misses and
#                           the toolchain job builds the run's one fresh copy.
#   pull [toolchain|it]     takes the run's image: IMAGE_TAR (+ IMAGE_ID), the
#                           one build handed over as an artifact, loaded and
#                           refused unless its id is the builder's (the id is
#                           written to IMAGE_ID_DIR/<family>.iid, which
#                           `make -s <family>-image-id` reads on a trusted
#                           run); else, for the toolchain, IMAGE_REF, the
#                           digest resolved once; else the lookup itself, as
#                           in v5. A handover that cannot be taken fails,
#                           never builds.
#   save toolchain|it <f>   writes the daemon's image to <f>, prints its id
#   hash [toolchain|it]     v7 (ci-template v1.85.2): prints the content hash
#                           alone (without this repository's pr- prefix);
#                           no daemon, no network
#   publish [make args]     toolchain-image.yml only, on main: build, scan and
#                           push the toolchain image when ghcr.io lacks its hash
# The ghcr.io tag is the CONTENT hash and the class `main`: `<hash>-main`,
# where <hash> is the tag of `make -s toolchain-image` without this
# repository's `pr-` namespace prefix (a pull request or merge queue run's
# local tag is pr-<hash>), so every event class reads the tag main published.
# The integration image has no ghcr.io copy here: its tag hashes the whole
# tree, which no pull request or merge queue run shares with a main build,
# so it is built once per run and handed over by artifact only.
# A `main` or `mq` job (CI_CACHE_CLASS) never uses an image tag the daemon
# already holds unless it is main's published toolchain build; a `pr` job may.
# ci-image-cache.sh v5 (ci-template v1.77, adapted to this Android repository):
# the toolchain image cache on github.com is ghcr.io, under the repository:
# ghcr.io/<owner>/<repo>/toolchain:<hash>-main (lower case), where <hash> is
# the content hash `make -s toolchain-image` puts in its tag (a pull request
# run's tag is pr-<hash>; the prefix is dropped, so main's image serves it).
#
# pull exits 0 when the daemon holds the image after it, and 1 on a miss, an
# unreachable registry, no GHCR_TOKEN, or a trusted run with no handover
# (IMAGE_FRESH=true builds every image it uses from its own inputs, in this
# run, so it never takes a published one); the caller then builds the image
# as before, unless the run handed one over. publish logs in with the
# workflow's GITHUB_TOKEN (packages: write), passed as GHCR_TOKEN; resolve
# and pull use the job's GITHUB_TOKEN (packages: read). The token reaches
# docker and curl on stdin only, never a command line. Before the push,
# publish scans the image with the pinned trivy (scripts/install-trivy.sh; a
# fixed CRITICAL or HIGH finding refuses the push) and refuses an image whose
# history or config carries a private address, a runner-provided address or
# a credential (scripts/ci-image-history.sh v2, v8). Off github.com there is no
# registry cache here: resolve and pull miss and publish refuses.
set -euo pipefail

die() { echo "ci-image-cache: $*" >&2; exit 1; }
# record_id <id>: with IMAGE_ID_DIR set, write the image ID this job takes to
# IMAGE_ID_DIR/<family>.iid and its tag to <family>.tag, which the Makefile's
# image_id prints with no second look at the tag (another job on a shared
# daemon can move the tag in between).
record_id() {
  [ -n "${IMAGE_ID_DIR:-}" ] || return 0
  mkdir -p "$IMAGE_ID_DIR"
  printf '%s\n' "$1" > "$IMAGE_ID_DIR/$fam.iid"
  printf '%s\n' "$local_tag" > "$IMAGE_ID_DIR/$fam.tag"
}

# The digest of ghcr.io/$path:$tag, read-only, with the job token on stdin.
# Prints sha256:<64 hex> and returns 0, or prints nothing and returns 1.
ghcr_digest() {
  local path=$1 tag=$2 tok digest
  [ -n "${GHCR_TOKEN:-}" ] || return 1
  tok=$(printf 'user = "x-access-token:%s"\n' "$GHCR_TOKEN" \
    | curl -fsS --max-time 20 -K - "https://ghcr.io/token?scope=repository:$path:pull" 2>/dev/null \
    | sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p') || tok=''
  [ -n "$tok" ] || return 1
  digest=$(printf 'header = "Authorization: Bearer %s"\n' "$tok" \
    | curl -fsSI --max-time 20 -K - \
        -H 'Accept: application/vnd.oci.image.index.v1+json' \
        -H 'Accept: application/vnd.docker.distribution.manifest.list.v2+json' \
        -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
        -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
        "https://ghcr.io/v2/$path/manifests/$tag" 2>/dev/null \
    | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest:[[:space:]]*//p') || digest=''
  unset tok
  [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
  printf '%s' "$digest"
}

ghcr() {
  local cmd=${1:-} fam=toolchain local_tag repo path hash tag ref digest want got class held try
  [ $# -gt 0 ] && shift
  case ${1:-} in toolchain|it) fam=$1; shift ;; esac
  local_tag=$(make -s "$fam-image") || die "make -s $fam-image failed"
  case $local_tag in
    *:*) ;;
    *) die "make -s $fam-image printed '$local_tag', not <name>:<tag>" ;;
  esac
  repo=${GITHUB_REPOSITORY:-}
  [ -n "$repo" ] || die "GITHUB_REPOSITORY is not set"
  path="$(printf '%s' "$repo" | tr '[:upper:]' '[:lower:]')/toolchain"
  hash=${local_tag##*:}
  hash=${hash#pr-}
  [[ $hash =~ ^[A-Za-z0-9_.-]{1,100}$ ]] || die "the $fam content hash '$hash' is not a tag"
  # The ONE tag every event class reads, and only main writes.
  tag="$hash-main"
  ref="ghcr.io/$path:$tag"
  cfg=$(mktemp -d)
  trap 'rm -f "${cfg:-/nonexistent}/config.json"; rm -rf "${cfg:-/nonexistent}/trivy"; rm -f "${cfg:-/nonexistent}/toolchain-image.tar"; rmdir "${cfg:-/nonexistent}" 2>/dev/null || true' EXIT
  case $cmd in
    hash)
      printf '%s\n' "$hash"
      exit 0
      ;;
    resolve)
      # v6: read-only. Prints ghcr.io/<path>@<digest> of main's tag for this
      # content hash and exits 0, or exits 1 on a miss (or no token, or an
      # unreachable registry, or a trusted run). It needs no Docker daemon.
      [ "$fam" = toolchain ] || die "resolve takes the toolchain image only (the integration image is never published)"
      if [ "${IMAGE_FRESH:-false}" = true ]; then
        echo "ci-image-cache: IMAGE_FRESH=true; this trusted run builds its own toolchain image, once" >&2
        exit 1
      fi
      if digest=$(ghcr_digest "$path" "$tag"); then
        printf 'ghcr.io/%s@%s\n' "$path" "$digest"
        exit 0
      fi
      echo "ci-image-cache: $ref is not in ghcr.io (or the lookup failed)" >&2
      exit 1
      ;;
    pull)
      # v6: the run's one build, handed over as an artifact (IMAGE_TAR, the
      # file `save` wrote). It must load as $local_tag with the builder's
      # image id (IMAGE_ID); anything else fails the job: a handover that
      # does not arrive is never answered by a second build. A trusted run
      # takes it too: the toolchain or integration-image job built it fresh
      # in this run, and the id it ran under is the one checked here.
      if [ -n "${IMAGE_TAR:-}" ]; then
        [ -s "$IMAGE_TAR" ] || die "the handed-over $fam image $IMAGE_TAR is missing or empty"
        docker load -q -i "$IMAGE_TAR" >/dev/null || die "docker load of $IMAGE_TAR failed"
        got=$(docker image inspect -f '{{.Id}}' "$local_tag" 2>/dev/null) || die "$IMAGE_TAR does not hold $local_tag"
        want=${IMAGE_ID:-}
        [ -n "$want" ] && [ "$got" = "$want" ] || die "$local_tag loaded as $got, not the builder's ${want:-<no id>}"
        record_id "$got"
        echo "ci-image-cache: loaded $local_tag ($got), built once in this run"
        exit 0
      fi
      if [ "${IMAGE_FRESH:-false}" = true ]; then
        echo "ci-image-cache: IMAGE_FRESH=true; this trusted run builds its own $fam image"
        exit 1
      fi
      # v6: the trust class (CI_CACHE_CLASS, else from the event): `main` for
      # a push or schedule, `mq` for merge_group, `pr` for the rest. On a
      # shared daemon a pull request job can leave any image under any tag,
      # so a `main` or `mq` job never uses a tag the daemon already holds
      # unless it is the very image main published for this hash; a held tag
      # that is not is left alone and the job takes or builds the right one
      # (the Makefile keeps no held tag in a main or mq run, IMAGE_TRUST_CLASS).
      # Never untag it. On a shared daemon the tag can be the image
      # another job, of this run or another, has just built and is about to
      # run: `docker image rm` of its only name deleted it under that job.
      class=${CI_CACHE_CLASS:-}
      if [ -z "$class" ]; then
        case ${GITHUB_EVENT_NAME:-} in
          push | schedule) class=main ;;
          merge_group) class=mq ;;
          *) class='pr' ;;
        esac
      fi
      case $class in pr | mq | main) ;; *) die "CI_CACHE_CLASS must be pr, mq or main: $class" ;; esac
      held=$(docker image inspect -f '{{.Id}}' "$local_tag" 2>/dev/null) || held=''
      distrust() {
        [ -n "$held" ] || return 0
        echo "ci-image-cache: the daemon's $local_tag ($held) is not main's published build; a $class job does not use it (and leaves the tag to whoever holds it)"
        held=''
      }
      if [ -n "$held" ] && [ "$class" = pr ]; then
        record_id "$held"
        echo "ci-image-cache: the daemon holds $local_tag; no pull (a pr job)"
        exit 0
      fi
      if [ "$fam" = it ]; then
        # No published integration image here (its tag hashes the tree): a
        # job that took no handover builds it on its host.
        distrust
        echo "ci-image-cache: no integration image handed over; the job builds $local_tag"
        exit 1
      fi
      if [ -z "${GHCR_TOKEN:-}" ]; then
        distrust
        echo "ci-image-cache: no GHCR_TOKEN (the job's GITHUB_TOKEN); the job builds $local_tag"
        exit 1
      fi
      # v6: IMAGE_REF is the digest reference the run resolved once
      # (`resolve`); without it the job looks the tag up itself.
      if [ -n "${IMAGE_REF:-}" ]; then
        case $IMAGE_REF in
          "ghcr.io/$path@sha256:"*) digest=${IMAGE_REF#*@} ;;
          *) die "IMAGE_REF '$IMAGE_REF' is not a ghcr.io/$path digest reference" ;;
        esac
        [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || die "IMAGE_REF carries no sha256 digest"
      elif ! digest=$(ghcr_digest "$path" "$tag"); then
        distrust
        echo "ci-image-cache: $ref is not in ghcr.io (or the lookup failed); the job builds $local_tag"
        exit 1
      fi
      printf '%s' "$GHCR_TOKEN" | DOCKER_CONFIG=$cfg docker login ghcr.io -u x-access-token --password-stdin >/dev/null 2>&1 \
        || { distrust; echo "ci-image-cache: the ghcr.io login failed; the job builds $local_tag"; exit 1; }
      if ! DOCKER_CONFIG=$cfg docker pull -q "ghcr.io/$path@$digest" >/dev/null 2>&1; then
        distrust
        echo "ci-image-cache: the pull of ghcr.io/$path@$digest failed; the job builds $local_tag"
        exit 1
      fi
      got=$(docker image inspect -f '{{.Id}}' "ghcr.io/$path@$digest" 2>/dev/null) || got=''
      if [ -n "$held" ] && [ "$held" != "$got" ]; then
        echo "ci-image-cache: the daemon's $local_tag ($held) is not main's build ($got); main's replaces it"
      fi
      docker tag "ghcr.io/$path@$digest" "$local_tag"
      docker image rm "ghcr.io/$path@$digest" >/dev/null 2>&1 || true   # untags only
      [ -z "$got" ] || record_id "$got"
      echo "ci-image-cache: pulled ghcr.io/$path@$digest ($tag) as $local_tag"
      exit 0
      ;;
    save)
      # v6: `save <family> <file>` writes the image the daemon holds as
      # $local_tag to <file> for the run's other jobs and prints its id.
      [ -n "${1:-}" ] || die "usage: ci-image-cache.sh save toolchain|it <file>"
      got=$(docker image inspect -f '{{.Id}}' "$local_tag" 2>/dev/null) || die "the daemon holds no $local_tag to save"
      # v8: a hand-off is a workflow artifact, which anyone who can read a
      # public repository's runs can download: the image is checked first.
      scripts/ci-image-history.sh "$local_tag" \
        || die "$local_tag carries a private address, a runner-provided address or a credential in its history or config; refusing to save it"
      docker save -o "$1" "$local_tag" || die "docker save of $local_tag failed"
      printf '%s\n' "$got"
      exit 0
      ;;
    publish)
      [ "$fam" = toolchain ] || die "publish takes the toolchain image only"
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
      # A cache address (any DEVCACHE_* value) or proxy setting in the history or config never leaves the host.
      make -s image-history-check IMAGES="$id" \
        || die "$local_tag carries a cache address or proxy setting in its history or config; refusing the push"
      docker tag "$id" "$ref"
      docker save -o "$tar" "$ref"
      mkdir -p "$cfg/trivy"
      scripts/install-trivy.sh "$cfg/trivy" >/dev/null
      if ! "$cfg/trivy/trivy" image --quiet --input "$tar" --ignore-unfixed --severity CRITICAL,HIGH --exit-code 1; then
        docker image rm "$ref" >/dev/null 2>&1 || true
        die "trivy image found a fixed CRITICAL or HIGH vulnerability in $local_tag; refusing the push"
      fi
      rm -f "$tar"
      if ! scripts/ci-image-history.sh "$ref"; then
        docker image rm "$ref" >/dev/null 2>&1 || true
        die "$local_tag carries a private address, a runner-provided address or a credential in its history or config; refusing the push"
      fi
      # v7: ghcr.io at times denies the push that creates a new package and
      # takes the same push a minute later: a bounded retry, then a failure
      # that says what to check.
      try=1
      until DOCKER_CONFIG=$cfg docker push -q "$ref" >/dev/null; do
        [ "$try" -lt "${CI_PUBLISH_TRIES:-4}" ] \
          || die "ghcr.io refused the push of $ref $try times; if the package ghcr.io/$path exists, an organization owner adds this repository with the Write role under the package's Manage Actions access"
        echo "ci-image-cache: ghcr.io refused the push of $ref (attempt $try); retrying in ${CI_PUBLISH_WAIT:-30}s"
        sleep "${CI_PUBLISH_WAIT:-30}"
        try=$((try + 1))
      done
      digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$ref" 2>/dev/null || echo unknown)
      docker image rm "$ref" >/dev/null 2>&1 || true
      echo "ci-image-cache: published $local_tag as $digest"
      echo "::notice title=toolchain-image::$digest"
      exit 0
      ;;
    *)
      die "usage: ci-image-cache.sh resolve | pull [toolchain|it] | save toolchain|it <file> | publish [make args]"
      ;;
  esac
}

case ${GITHUB_SERVER_URL:-} in
  https://github.com) ghcr "$@" ;;
esac
case ${1:-} in
  resolve) echo "ci-image-cache: no registry off github.com" >&2; exit 1 ;;
  pull) echo "ci-image-cache: no registry cache off github.com; the job builds the image"; exit 1 ;;
  save) die "save runs on github.com only (the handover is an Actions artifact)" ;;
  publish) die "publish runs on github.com only" ;;
  *) die "usage: ci-image-cache.sh resolve | pull [toolchain|it] | save toolchain|it <file> | publish [make args]" ;;
esac
