#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Run a command in the toolchain image against a copy of the checkout, hardened, with cache volumes and the job's CPU bound. Usage: scripts/in-toolchain-image.sh <image> <command...>
# CI_CGROUP_PARENT (default ci.slice) is the cgroup parent of every container this starts: on the runner host
# ci.slice bounds all CI containers together, and a container outside it is not bounded at all. Set it empty
# on a host with no ci.slice to pass no --cgroup-parent.
# IN_IMAGE_MAX_CPUS (default 8) caps --cpus, an explicit IN_IMAGE_CPUS too, so one job does not ask for the
# whole host and crowd out the other CI containers in ci.slice.
set -euo pipefail

# v8: the size under which a pr or mq cache volume counts as nearly empty.
SEED_MIN_KIB=524288

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <image> <command...>" >&2
  exit 2
fi
image=$1
shift
# With IMAGE_FRESH=true only a sha256: image ID is accepted.
if [ "${IMAGE_FRESH:-false}" = true ] && ! [[ $image =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "IMAGE_FRESH=true: <image> must be the sha256: ID the run built, not $image" >&2
  exit 2
fi
network=${IN_IMAGE_NETWORK:-none}
case $network in
  none | bridge) ;;
  *) echo "IN_IMAGE_NETWORK must be none or bridge: $network" >&2; exit 2 ;;
esac

# Run as uid 1000, the owner of /src; IN_IMAGE_UID overrides.
: "${IN_IMAGE_UID:=1000}"
uid=${IN_IMAGE_UID:-10001}
case $uid in
  "" | 0 | *[!0-9]*) echo "IN_IMAGE_UID must be a non-root numeric uid: $uid" >&2; exit 2 ;;
esac
prefix=${CI_STACK_PREFIX:-$(basename "$PWD")-ci-}
name="${prefix}tc-$$-${RANDOM}"
cache=${CI_CACHE:-on}
case $cache in
  on | off) ;;
  *) echo "CI_CACHE must be on or off: $cache" >&2; exit 2 ;;
esac
# CI_CACHE_CLASS (in-toolchain-template v7, ci-template v1.85.0): `main` (a
# push or schedule on main), `mq` (merge_group) or `pr` (everything else). A
# merge group is about to become main, so it never shares the `pr` volumes a
# pull request writes. A `pr` or `mq` volume that is still empty is seeded
# once from main's, mounted read-only: no class but main writes main's.
# in-toolchain-template v8 (ci-template v1.85.3): a `pr` or `mq` volume that
# is nearly empty is seeded too, not only an empty one: each kind (gobuild,
# golangci, gomod) is copied from main's when the class's holds less than
# SEED_MIN_KIB (512 MiB) and less than a quarter of main's, so a volume a
# cancelled or failed first run left with a few files no longer runs cold.
class=${CI_CACHE_CLASS:-pr}
case $class in
  pr | mq | main) ;;
  *) echo "CI_CACHE_CLASS must be pr, mq or main: $class" >&2; exit 2 ;;
esac
cpus=${IN_IMAGE_CPUS:-}
if [ -z "$cpus" ]; then
  quota=max period=100000
  if [ -r /sys/fs/cgroup/cpu.max ]; then read -r quota period < /sys/fs/cgroup/cpu.max; fi
  case $quota in
    max | "" | *[!0-9]*) cpus=$(nproc) ;;
    *) cpus=$(((quota + period - 1) / period)) ;;
  esac
fi
case $cpus in
  "" | 0 | *[!0-9]*) echo "IN_IMAGE_CPUS must be a positive integer: $cpus" >&2; exit 2 ;;
esac
max_cpus=${IN_IMAGE_MAX_CPUS:-8}
case $max_cpus in
  "" | 0 | *[!0-9]*) echo "IN_IMAGE_MAX_CPUS must be a positive integer: $max_cpus" >&2; exit 2 ;;
esac
cgroup_parent=${CI_CGROUP_PARENT-ci.slice}
cgroup_re='^[A-Za-z0-9][A-Za-z0-9_.@:/-]*$'
if [ -n "$cgroup_parent" ] && ! [[ $cgroup_parent =~ $cgroup_re ]]; then
  echo "CI_CGROUP_PARENT must be a cgroup name such as ci.slice, or empty: $cgroup_parent" >&2
  exit 2
fi
cgroup_args=()
if [ -n "$cgroup_parent" ]; then cgroup_args=(--cgroup-parent "$cgroup_parent"); fi
# Cap --cpus at the daemon's NCPU.
daemon_cpus=$(docker info --format '{{.NCPU}}' 2>/dev/null || true)
case $daemon_cpus in
  "" | 0 | *[!0-9]*) ;;
  *) if [ "$cpus" -gt "$daemon_cpus" ]; then cpus=$daemon_cpus; fi ;;
esac
# Cap --cpus at IN_IMAGE_MAX_CPUS, an explicit IN_IMAGE_CPUS too.
if [ "$cpus" -gt "$max_cpus" ]; then cpus=$max_cpus; fi
args=(
  --name "$name"
  "${cgroup_args[@]}"
  --cpus "$cpus"
  --env GOMAXPROCS="$cpus"
  --env GOFLAGS="-p=$cpus"
  --init
  --cap-drop ALL
  --security-opt no-new-privileges:true
  --pids-limit 16384
  --ulimit memlock=67108864:67108864
  --ulimit core=1048576:1048576
  --ulimit nofile=65536:65536
  --tmpfs "/tmp:rw,exec,nosuid,nodev,size=3g,mode=1777"
  --network "$network"
  --user "$uid:$uid"
  --workdir /src
  --env HOME=/tmp
  --env CI="${CI:-}"
)
modcache=/tmp/gomodcache
if [ "$cache" = on ]; then
  vols="${prefix}cache-${class}"
  main="${prefix}cache-main"
  # v8: a pr or mq volume that is empty or nearly empty (under SEED_MIN_KIB
  # and under a quarter of main's, by du -sk) starts from main's (read-only
  # here); main's is never mounted writable by another class.
  seed=
  margs=()
  if [ "$class" != main ]; then
    seed="for k in gobuild golangci gomod; do [ -d /m/\$k ] || continue; c=\$(du -sk /c/\$k 2>/dev/null | cut -f1); m=\$(du -sk /m/\$k 2>/dev/null | cut -f1); c=\${c:-0}; m=\${m:-0}; if [ -n \"\$(ls -A /c/\$k 2>/dev/null)\" ]; then [ \"\$c\" -lt $SEED_MIN_KIB ] && [ \$((c * 4)) -lt \"\$m\" ] || continue; fi; cp -a /m/\$k/. /c/\$k/ 2>/dev/null || true; done; "
    margs=(-v "$main-gobuild:/m/gobuild:ro" -v "$main-golangci:/m/golangci:ro" -v "$main-gomod:/m/gomod:ro")
  fi
  docker run --rm "${cgroup_args[@]}" --cpus 1 --network none --cap-drop ALL --cap-add CHOWN \
    --security-opt no-new-privileges:true --user 0:0 \
    -v "$vols-gobuild:/c/gobuild" -v "$vols-golangci:/c/golangci" -v "$vols-gomod:/c/gomod" "${margs[@]}" \
    "$image" sh -c "${seed}for d in /c/*; do [ \"\$(stat -c %u:%g \"\$d\")\" = $uid:$uid ] || chown -R $uid:$uid \"\$d\"; done" >/dev/null
  args+=(
    -v "$vols-gobuild:/cache/gobuild" --env GOCACHE=/cache/gobuild
    -v "$vols-golangci:/cache/golangci" --env GOLANGCI_LINT_CACHE=/cache/golangci
  )
  if [ "$network" = bridge ]; then
    args+=(-v "$vols-gomod:/cache/gomod")
    modcache=/cache/gomod
  fi
fi
if [ "$network" = bridge ]; then
  # Modules come from the proxy only: no `direct` fallback.
  args+=(--env "GOPROXY=https://proxy.golang.org" --env "GOMODCACHE=$modcache")
  # Pass the runner's Trivy database repositories through to the stage.
  for v in GOPRIVATE GIT_CONFIG_COUNT GIT_CONFIG_KEY_0 GIT_CONFIG_VALUE_0 \
    TRIVY_DB_REPOSITORY TRIVY_JAVA_DB_REPOSITORY TRIVY_INSECURE; do
    if [ -n "${!v:-}" ]; then args+=(--env "$v"); fi
  done
fi
# A fresh GRADLE_USER_HOME per stage on an anonymous volume; user.home and ANDROID_USER_HOME in /tmp.
args+=(
  --volume /gradle-home --env GRADLE_USER_HOME=/gradle-home
  --env ANDROID_USER_HOME=/tmp/.android
  --env JAVA_TOOL_OPTIONS=-Duser.home=/tmp
)

cleanup() { docker rm -f -v "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker create "${args[@]}" "$image" sh -c "$*" >/dev/null
tar -C "$PWD" --owner="$uid" --group="$uid" --numeric-owner -cf - . |
  docker cp -a - "$name:/src"
# IN_IMAGE_COPY_OUT: space-separated paths under /src copied back to the same
# paths under $PWD after the command, whether or not it passed. A path the
# command did not write fails the step only when the command passed.
rc=0
docker start -a "$name" || rc=$?
for p in ${IN_IMAGE_COPY_OUT:-}; do
  case $p in /* | *..*) echo "IN_IMAGE_COPY_OUT paths are relative to /src without ..: $p" >&2; exit 2 ;; esac
  mkdir -p "$PWD/$(dirname "$p")"
  docker cp "$name:/src/$p" - | tar -C "$PWD/$(dirname "$p")" -xf - || { [ "$rc" != 0 ] || rc=1; }
done
exit "$rc"
