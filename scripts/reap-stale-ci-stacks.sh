#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Remove this repo's stale CI compose stacks, containers, leases and idle images on a long-lived runner host, under the daemon image lock. Usage: scripts/reap-stale-ci-stacks.sh <prefix> [min-age-seconds]
# REAP_DRY_RUN=1 prints what would go; a failed removal never fails the job.
# v6: every docker call runs under REAP_CMD_TIMEOUT seconds (default 30), and no new item starts and the image-lock wait stops once REAP_BUDGET seconds (default 300) have passed, since a docker inspect can block for as long as another job's docker cp holds the container; a container not inspected in time is kept, what the budget leaves is the next job's reap, and either is a warning: the reaper exits 0. An image whose tag time is not read in time, or is empty, is kept.
set -u

prefix=${1:-}
min_age=${2:-11100}
case $prefix in
  '' | *[!A-Za-z0-9_.-]*) echo "usage: $0 <prefix [A-Za-z0-9_.-]> [min-age-seconds]" >&2; exit 2 ;;
esac
case $min_age in
  '' | *[!0-9]*) echo "min-age-seconds must be a number: $min_age" >&2; exit 2 ;;
esac
image_min_age=${REAP_IMAGE_MIN_AGE:-7200}
case $image_min_age in
  '' | *[!0-9]*) echo "REAP_IMAGE_MIN_AGE must be a number: $image_min_age" >&2; exit 2 ;;
esac
# The image families (above).
image_repos="${prefix}it ${REAP_IMAGE_REPOS:-}"
for repo in ${REAP_IMAGE_REPOS:-}; do
  case $repo in
    *[!a-z0-9_./-]*) echo "REAP_IMAGE_REPOS: not an image repository name: $repo" >&2; exit 2 ;;
  esac
done

lock_wait=${REAP_LOCK_WAIT:-60}
case $lock_wait in
  '' | *[!0-9]*) echo "REAP_LOCK_WAIT must be a number: $lock_wait" >&2; exit 2 ;;
esac
cmd_timeout=${REAP_CMD_TIMEOUT:-30}
case $cmd_timeout in
  '' | *[!0-9]*) echo "REAP_CMD_TIMEOUT must be a positive number: $cmd_timeout" >&2; exit 2 ;;
esac
[ "$((10#$cmd_timeout))" -gt 0 ] || { echo "REAP_CMD_TIMEOUT must be a positive number: $cmd_timeout" >&2; exit 2; }
budget=${REAP_BUDGET:-300}
case $budget in
  '' | *[!0-9]*) echo "REAP_BUDGET must be a number: $budget" >&2; exit 2 ;;
esac

now=$(date +%s)

# dk <args...>: docker under the per-call bound (v6); a call that does not
# answer in time fails like any other failed call.
dk() { timeout -k 5 "$cmd_timeout" docker "$@"; }

# in_budget: 0 while REAP_BUDGET lasts; else a warning, once, and 1.
budget_spent=0
in_budget() {
  [ "$SECONDS" -lt "$((10#$budget))" ] && return 0
  if [ "$budget_spent" = 0 ]; then
    echo "::warning::reaper: the ${budget}s budget is spent; what is left goes on the next job's reap"
    budget_spent=1
  fi
  return 1
}

# run <command...>: the command, or only its echo under REAP_DRY_RUN=1.
run() {
  if [ "${REAP_DRY_RUN:-0}" = 1 ]; then echo "dry   $*"; else timeout -k 5 "$cmd_timeout" "$@" >/dev/null; fi
}

# stale <container>: 0 when the container is stale (as above), 1 otherwise.
stale() {
  local out state finished created expires t
  if ! out=$(dk inspect \
    -f '{{.State.Status}} {{.State.FinishedAt}} {{.Created}} {{index .Config.Labels "ci.lease.expires"}}' "$1" 2>/dev/null); then
    echo "warn  container $1 kept (inspect failed or did not answer within ${cmd_timeout}s)"
    return 1
  fi
  read -r state finished created expires <<<"$out" || return 1
  case $state in
    exited | dead) t=$finished ;;
    created) t=$created ;;
    *) return 1 ;;
  esac
  t=$(date -d "$t" +%s 2>/dev/null) || return 1
  # A lease past its expiry (above).
  case $expires in
    '' | *[!0-9]*) ;;
    *) [ "$now" -lt "$expires" ] || return 0 ;;
  esac
  [ $((now - t)) -ge "$min_age" ]
}

# image_lock: take the daemon's image lock (above), waiting up to
# REAP_LOCK_WAIT seconds; 1 when it is not taken. image_unlock drops it.
lock="${prefix}image-lock"
lock_id=
image_lock() {
  local base="$lock:base" held at t i
  for ((i = 0; i < lock_wait; i++)); do
    in_budget || return 1
    dk image inspect "$base" >/dev/null 2>&1 ||
      head -c 1024 /dev/zero | dk import - "$base" >/dev/null 2>&1
    lock_id=$(dk create --pull never --name "$lock" "$base" true 2>/dev/null) && return 0
    lock_id=
    if read -r held at < <(dk inspect -f '{{.Id}} {{.Created}}' "$lock" 2>/dev/null) &&
      t=$(date -d "$at" +%s 2>/dev/null) && [ $(($(date +%s) - t)) -ge 600 ]; then
      echo "lock  removing the stale $lock (created $at)"
      dk rm "$held" >/dev/null 2>&1
      continue
    fi
    sleep 1
  done
  return 1
}
image_unlock() {
  [ -z "$lock_id" ] || dk rm "$lock_id" >/dev/null 2>&1
  lock_id=
}
trap image_unlock EXIT

reaped=0

# Compose projects.
for project in $(dk ps -a --filter label=com.docker.compose.project \
    --format '{{.Label "com.docker.compose.project"}}' | sort -u); do
  case $project in "$prefix"*) ;; *) continue ;; esac
  in_budget || break
  ids=$(dk ps -aq --filter "label=com.docker.compose.project=$project") || continue
  keep=0
  for id in $ids; do
    if ! in_budget || ! stale "$id"; then keep=1; break; fi
  done
  if [ "$keep" = 1 ]; then
    echo "keep  $project (a container is live or stopped within ${min_age}s)"
    continue
  fi
  # shellcheck disable=SC2086 # one id per word
  set -- $ids
  echo "reap  $project: $# container(s)"
  run docker rm -v "$@" || echo "warn  $project: container removal failed"
  for net in $(dk network ls -q --filter "label=com.docker.compose.project=$project"); do
    run docker network rm "$net" || echo "warn  $project: network $net not removed"
  done
  for vol in $(dk volume ls -q --filter "label=com.docker.compose.project=$project"); do
    run docker volume rm "$vol" || echo "warn  $project: volume $vol not removed"
  done
  reaped=$((reaped + 1))
done

# Containers outside compose.
while read -r id name project; do
  [ -z "$project" ] || continue
  case $name in "$prefix"*) ;; *) continue ;; esac
  in_budget || break
  if stale "$id"; then
    echo "reap  container $name"
    run docker rm -v "$id" || echo "warn  container $name not removed"
  fi
done < <(dk ps -a --filter "name=^$prefix" \
  --format '{{.ID}} {{.Names}} {{.Label "com.docker.compose.project"}}')

# Content-addressed images (above): every family in image_repos, their untagged images, and the in-use check (above).
images=0
in_use=' '

# reap_image <ref>: remove the image <ref> (a tag, or an untagged image's ID)
# when no container uses it and its last use is REAP_IMAGE_MIN_AGE ago.
reap_image() {
  local id='' created='' tagged frac t
  read -r id created < <(dk image inspect -f '{{.Id}} {{.Created}}' "$1" 2>/dev/null)
  if [ -z "$id" ] || [ -z "$created" ]; then
    echo "keep  image $1 (docker image inspect gave no id)"
    return 0
  fi
  case $in_use in *" $id "*)
    echo "keep  image $1 (a container uses it: a lease or a live stage)"
    return 0 ;;
  esac
  t=$(date -d "$created" +%s 2>/dev/null) || return 0
  # v6: no pipe, so a tag-time inspect that fails or times out is seen; an
  # empty value would read as midnight today under date -d, so it keeps the
  # image, and so does a tag time date cannot read.
  if ! tagged=$(dk image inspect -f '{{.Metadata.LastTagTime}}' "$1" 2>/dev/null) || [ -z "$tagged" ]; then
    echo "keep  image $1 (docker image inspect gave no tag time within ${cmd_timeout}s)"
    return 0
  fi
  # date -d takes the tag time without fraction and zone; a never-tagged image reports a large negative time.
  case $tagged in *.*) frac=${tagged#*.}; tagged=${tagged%%.*}${frac#"${frac%%[!0-9]*}"} ;; esac
  case ${tagged##* } in '' | *[!A-Z]*) ;; *) tagged=${tagged% *} ;; esac
  if ! tagged=$(date -d "$tagged" +%s 2>/dev/null) || [ -z "$tagged" ]; then
    echo "keep  image $1 (its tag time could not be read)"
    return 0
  fi
  case $tagged in ''|*[!0-9]*) ;; *) [ "$tagged" -le "$t" ] || t=$tagged ;; esac
  if [ $((now - t)) -lt "$image_min_age" ]; then
    echo "keep  image $1 (created or tagged within ${image_min_age}s)"
    return 0
  fi
  echo "reap  image $1"
  if run docker image rm "$1"; then images=$((images + 1)); else echo "warn  image $1 not removed (in use?)"; fi
}

if [ "${REAP_DRY_RUN:-0}" = 1 ] || image_lock; then
  # The image IDs a container uses (a lease, a stage, a stack), read under
  # the lock and after the stale leases went above. v6: when that list cannot
  # be read in time (an inspect timed out), every image is kept; a container
  # gone between the ps and the inspect (exit 1) is no use and no failure.
  in_use_ok=1
  all_ids=$(dk ps -aq) || in_use_ok=0
  users=
  if [ "$in_use_ok" = 1 ] && [ -n "$all_ids" ]; then
    # shellcheck disable=SC2086 # one id per word
    users=$(dk inspect -f '{{.Image}}' $all_ids 2>/dev/null)
    case $? in 0 | 1) ;; *) in_use_ok=0 ;; esac
  fi
  if [ "$in_use_ok" = 1 ]; then
    in_use=" $(printf '%s' "$users" | tr '\n' ' ') "
    for repo in $image_repos; do
      for ref in $(dk images --filter "reference=$repo" --format '{{.Repository}}:{{.Tag}}'); do
        in_budget || break 2
        case $ref in "$repo:"*) reap_image "$ref" ;; esac
      done
      for id in $(dk images -q --no-trunc --filter dangling=true --filter "label=ci.image.repository=$repo"); do
        in_budget || break 2
        reap_image "$id"
      done
    done
  else
    echo "keep  every image (the images in use could not be listed within ${cmd_timeout}s)"
  fi
else
  echo "keep  every image (the image lock was not free within ${lock_wait}s)"
fi
image_unlock

if [ "${REAP_DRY_RUN:-0}" = 1 ]; then done_as="would be removed"; else done_as=removed; fi
echo "reaper: $reaped compose project(s) and $images image(s) $done_as for prefix '$prefix'"
exit 0
