#!/usr/bin/env bash
# Tests concurrent cold builds of one tag against a stub docker. `make build-image-test`.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
FAILED=0

mkdir -p "${T}/bin"
# docker: state under $S. names/<ref, / as %> = the ID that name points at;
# ids = every image ID built; log = builds and tags, one line each.
cat > "${T}/bin/docker" << 'EOF'
#!/usr/bin/env bash
S=${STUB_STATE:?}
f() { printf '%s/names/%s' "${S}" "${1//\//%}"; }
cmd=$1; shift
case ${cmd} in
build)
	name= iid= target= bargs=
	while [ $# -gt 0 ]; do
		case $1 in
		-t) name=$2; shift 2 ;;
		--iidfile) iid=$2; shift 2 ;;
		--target) target=$2; shift 2 ;;
		--build-arg) bargs+=" $2"; shift 2 ;;
		# --secret id=<id>,env=<var>: recorded with whether <var> reached docker, never its value.
		--secret) v=${2##*env=}; bargs+=" secret:$2:${!v:+set}"; shift 2 ;;
		-f | --label) shift 2 ;;
		*) shift ;;
		esac
	done
	echo "${target}:${bargs}" >> "${S}/buildargs"
	[ -z "${STUB_BUILD_FAIL:-}" ] || { echo "ERROR: failed to solve: stub" >&2; exit 1; }
	if [ -n "${STUB_SAME_ID:-}" ]; then
		id=sha256:$(printf '%s' "${target}" | sha256sum | cut -c1-64)
	else
		id=sha256:$(printf '%s %s %s' "${target}" "$$" "${RANDOM}" | sha256sum | cut -c1-64)
	fi
	echo "${id}" >> "${S}/ids"
	# BuildKit's exporter: update the name; when that finds none, create it.
	if [ -n "${name}" ] && [ ! -e "$(f "${name}")" ]; then
		# Hold every build of this round here, between the miss and the create.
		: > "${S}/arrived.$$"
		for _ in $(seq 100); do
			[ "$(ls "${S}" | grep -c '^arrived\.')" -ge "${STUB_BUILDERS:-1}" ] && break
			sleep 0.1
		done
		if ! (set -C; echo "${id}" > "$(f "${name}")") 2> /dev/null; then
			echo "ERROR: failed to build: failed to solve: image \"docker.io/library/${name}\": already exists" >&2
			exit 1
		fi
	elif [ -n "${name}" ]; then
		echo "${id}" > "$(f "${name}")"
	fi
	echo "build ${name} ${id}" >> "${S}/log"
	[ -z "${iid}" ] || printf '%s' "${id}" > "${iid}"
	;;
tag)
	src=$1 dst=$2
	case ${src} in
	sha256:*) grep -qxF "${src}" "${S}/ids" || exit 1; id=${src} ;;
	*) [ -e "$(f "${src}")" ] || exit 1; id=$(cat "$(f "${src}")") ;;
	esac
	# The first STUB_TAG_FAILS tries fail: STUB_TAG_ERR=exists as a concurrent
	# re-tag's create does, else as some other error.
	echo "${dst}" >> "${S}/tagtries"
	if [ "$(wc -l < "${S}/tagtries")" -le "${STUB_TAG_FAILS:-0}" ]; then
		if [ "${STUB_TAG_ERR:-}" = exists ]; then
			echo "Error response from daemon: failed to create an image docker.io/library/${dst} with target ${id} after deleting the existing one: AlreadyExists: image \"docker.io/library/${dst}\": already exists" >&2
		else
			echo "Error response from daemon: stub: no space left on device" >&2
		fi
		exit 1
	fi
	# docker tag replaces the name, whoever wrote it.
	echo "${id}" > "$(f "${dst}").$$" && mv "$(f "${dst}").$$" "$(f "${dst}")"
	echo "tag ${dst} ${id}" >> "${S}/log"
	;;
image)
	sub=$1; shift
	case ${sub} in
	inspect)
		fmt=
		[ "$1" != -f ] || { fmt=$2; shift 2; }
		ref=$1
		case ${ref} in
		sha256:*) grep -qxF "${ref}" "${S}/ids" || exit 1; id=${ref} ;;
		*) [ -e "$(f "${ref}")" ] || exit 1; id=$(cat "$(f "${ref}")") ;;
		esac
		[ -z "${fmt}" ] || echo "${id}"
		;;
	rm) rm "$(f "$1")" ;;
	*) echo "stub docker: unexpected image ${sub}" >&2; exit 99 ;;
	esac
	;;
*) echo "stub docker: unexpected ${cmd}" >&2; exit 99 ;;
esac
EOF
chmod +x "${T}/bin/docker"

S="${T}/state"
reset() {
	rm -rf "${S}" "${T}"/ids-* "${T}"/out-*
	mkdir -p "${S}/names"
	: > "${S}/ids"
	: > "${S}/log"
	: > "${S}/tagtries"
}

# stub <command...>: the command against the stub docker.
stub() { env PATH="${T}/bin:${PATH}" STUB_STATE="${S}" "$@"; }

# pair <make args...>: two `make` at once, jobs a and b, each with its own
# IMAGE_ID_DIR (runner.temp); sets RC_A and RC_B.
pair() {
	local pa pb
	stub STUB_BUILDERS=2 make -s -C "${ROOT}" "$@" IMAGE_ID_DIR="${T}/ids-a" > "${T}/out-a" 2>&1 & pa=$!
	stub STUB_BUILDERS=2 make -s -C "${ROOT}" "$@" IMAGE_ID_DIR="${T}/ids-b" > "${T}/out-b" 2>&1 & pb=$!
	RC_A=0 RC_B=0
	wait "${pa}" || RC_A=$?
	wait "${pb}" || RC_B=$?
}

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
ne() { [ "$1" != "$2" ]; }
is_id() { [[ $1 =~ ^sha256:[0-9a-f]{64}$ ]]; }
built() { grep -qxF "$1" "${S}/ids"; }
names_of() { ls "${S}/names" | tr '%' '/' | sort | tr '\n' ' '; }
present() { grep -rqxF "$1" "${S}/names"; }
tag_id() { cat "${S}/names/${1//\//%}" 2> /dev/null || true; }

TC=$(make -s -C "${ROOT}" toolchain-image)
IT=xkey-android-ci-it:test

# The stub reproduces the race: two builds tagged alike, at once, and the
# second create fails with `already exists`.
reset
stub STUB_BUILDERS=2 docker build -t "${TC}" . > "${T}/out-a" 2>&1 & pa=$!
stub STUB_BUILDERS=2 docker build -t "${TC}" . > "${T}/out-b" 2>&1 & pb=$!
ra=0 rb=0
wait "${pa}" || ra=$?
wait "${pb}" || rb=$?
check "stub: two builds tagged alike: exactly one succeeds" eq "$(((ra == 0) + (rb == 0)))" 1
check "stub: the failure is 'already exists'" grep -qh "already exists" "${T}/out-a" "${T}/out-b"

for kind in toolchain it; do
	args=("docker-build-${kind}") idt=${kind}-image-id tag=${TC}
	if [ "${kind}" = it ]; then args+=(IT_IMAGE="${IT}"); tag=${IT}; fi

	# IMAGE_FRESH=true (a trusted run): each job runs on the ID its own build wrote.
	reset
	pair "${args[@]}" IMAGE_FRESH=true
	check "${kind}: fresh: both builds succeed" eq "${RC_A}${RC_B}" 00
	ida=$(stub make -s -C "${ROOT}" "${idt}" "${args[@]:1}" IMAGE_FRESH=true IMAGE_ID_DIR="${T}/ids-a" 2>&1 || true)
	idb=$(stub make -s -C "${ROOT}" "${idt}" "${args[@]:1}" IMAGE_FRESH=true IMAGE_ID_DIR="${T}/ids-b" 2>&1 || true)
	check "${kind}: fresh: job a's ID is a sha256: ID" is_id "${ida}"
	check "${kind}: fresh: job b's ID is a sha256: ID" is_id "${idb}"
	check "${kind}: fresh: job a's ID is one a build wrote" built "${ida}"
	check "${kind}: fresh: each job has its own build's ID" ne "${ida}" "${idb}"
	check "${kind}: fresh: job a's image is still on the daemon" present "${ida}"
	check "${kind}: fresh: job b's image is still on the daemon" present "${idb}"
	check "${kind}: fresh: the tag names one of the two" grep -qxF "$(tag_id "${tag}")" <(printf '%s\n' "${ida}" "${idb}")
	check "${kind}: fresh: the builds kept their own names (stages lease by ID)" eq "$(ls "${S}/names" | wc -l)" 3

	# The same, when BuildKit merges the two builds into one image.
	reset
	pair "${args[@]}" IMAGE_FRESH=true STUB_SAME_ID=1
	check "${kind}: fresh, one image: both builds succeed" eq "${RC_A}${RC_B}" 00
	ida=$(cat "${T}/ids-a/${kind}.iid" 2> /dev/null || true)
	check "${kind}: fresh, one image: job a's ID is the built one" eq "${ida}" "$(tag_id "${tag}")"

	# IMAGE_FRESH=false (a developer, a pull request): both succeed, the tag
	# names a built image, and no build's own name stays behind.
	reset
	pair "${args[@]}"
	check "${kind}: reuse mode: both builds succeed" eq "${RC_A}${RC_B}" 00
	id=$(stub make -s -C "${ROOT}" "${idt}" "${args[@]:1}" 2>&1 || true)
	check "${kind}: reuse mode: the tag's ID is a built one" built "${id}"
	check "${kind}: reuse mode: only the tag is left" eq "$(names_of)" "${tag} "

	# A failed build fails the make and leaves the tag where it was.
	reset
	echo sha256:old > "${S}/names/${tag//\//%}"
	rc=0
	stub STUB_BUILD_FAIL=1 make -s -C "${ROOT}" "${args[@]}" IMAGE_FRESH=true IMAGE_ID_DIR="${T}/ids-a" > "${T}/out-a" 2>&1 || rc=$?
	check "${kind}: failed build: make fails" ne "${rc}" 0
	check "${kind}: failed build: no ID written" test ! -s "${T}/ids-a/${kind}.iid"
	check "${kind}: failed build: the tag is untouched" eq "$(tag_id "${tag}")" sha256:old
done

# The Alpine index sum reaches the integration build alone, and so does its
# Debian counterpart, APT_INDEX_SUM.
reset
stub make -s -C "${ROOT}" docker-build-it IT_IMAGE="${IT}" APK_INDEX_SUM=sum1 APT_INDEX_SUM=aptsum1 > "${T}/out-a" 2>&1 || true
stub make -s -C "${ROOT}" docker-build-toolchain APK_INDEX_SUM=sum1 APT_INDEX_SUM=aptsum1 > "${T}/out-b" 2>&1 || true
check "apk: the integration build takes APK_INDEX_SUM" grep -q '^integration:.* APK_INDEX_SUM=sum1' "${S}/buildargs"
check "apk: the toolchain build does not" eq "$(grep -c '^toolchain:.*APK_INDEX_SUM' "${S}/buildargs" || true)" 0
check "apk: the toolchain build ran" grep -q '^toolchain:' "${S}/buildargs"
check "apt: the integration build takes APT_INDEX_SUM" grep -q '^integration:.* APT_INDEX_SUM=aptsum1' "${S}/buildargs"
check "apt: the toolchain build does not" eq "$(grep -c '^toolchain:.*APT_INDEX_SUM' "${S}/buildargs" || true)" 0

# Cache addresses reach the build only as BuildKit secrets, and only when set.
reset
env -u DEVCACHE_APT_PROXY -u DEVCACHE_GOPROXY -u DEVCACHE_NPM_REGISTRY PATH="${T}/bin:${PATH}" STUB_STATE="${S}" \
	make -s -C "${ROOT}" docker-build-toolchain > "${T}/out-a" 2>&1 || true
check "cache: the build ran with no cache set" grep -q '^toolchain:' "${S}/buildargs"
check "cache: no secret when none is set" eq "$(grep -c 'secret:' "${S}/buildargs" || true)" 0
check "cache: no proxy build arg" eq "$(grep -c 'PROXY' "${S}/buildargs" || true)" 0
reset
stub DEVCACHE_APT_PROXY=http://apt-cache.example.invalid:3142 DEVCACHE_GOPROXY=http://go-cache.example.invalid \
	DEVCACHE_NPM_REGISTRY=http://npm-cache.example.invalid \
	make -s -C "${ROOT}" docker-build-it IT_IMAGE="${IT}" > "${T}/out-a" 2>&1 || true
check "cache: apt_proxy is a secret read from the environment" \
	grep -q '^integration:.* secret:id=apt_proxy,env=DEVCACHE_APT_PROXY:set' "${S}/buildargs"
check "cache: goproxy is a secret read from the environment" \
	grep -q '^integration:.* secret:id=goproxy,env=DEVCACHE_GOPROXY:set' "${S}/buildargs"
check "cache: npm_registry is a secret read from the environment" \
	grep -q '^integration:.* secret:id=npm_registry,env=DEVCACHE_NPM_REGISTRY:set' "${S}/buildargs"
reset
env -u DEVCACHE_NPM_REGISTRY PATH="${T}/bin:${PATH}" STUB_STATE="${S}" DEVCACHE_APT_PROXY=http://apt-cache.example.invalid:3142 \
	make -s -C "${ROOT}" docker-build-toolchain > "${T}/out-a" 2>&1 || true
check "cache: no npm_registry secret when DEVCACHE_NPM_REGISTRY is unset" \
	eq "$(grep -c 'secret:id=npm_registry' "${S}/buildargs" || true)" 0
check "cache: the other secrets still pass without it" grep -q '^toolchain:.* secret:id=apt_proxy' "${S}/buildargs"
check "cache: no address on the command line" eq "$(grep -c 'example.invalid' "${S}/buildargs" || true)" 0

# retag <fails> <exists|other> [--keep-name]: only `already exists` is retried, up to 5 tries; sets RC, ID and TRIES.
retag() {
	reset
	rc=0
	stub STUB_TAG_FAILS="$1" STUB_TAG_ERR="$2" BUILD_IMAGE_TAG_BACKOFF_MS=1 \
		"${ROOT}/scripts/build-image.sh" "${@:3}" "${TC}" - docker build > "${T}/out-a" 2>&1 || rc=$?
	RC=${rc} ID=$(tail -n 1 "${S}/ids") TRIES=$(wc -l < "${S}/tagtries")
}
for keep in "" --keep-name; do
	# kept: the names a build leaves besides the tag, its own with --keep-name.
	k=${keep:+keep-name: } kept=0
	[ -z "${keep}" ] || kept=1

	retag 1 exists ${keep:+"${keep}"}
	check "retag: ${k}one collision, then a free name: exits 0" eq "${RC}" 0
	check "retag: ${k}one collision, then a free name: the tag names the job's own build" eq "$(tag_id "${TC}")" "${ID}"
	check "retag: ${k}one collision, then a free name: two tries" eq "${TRIES}" 2
	check "retag: ${k}one collision, then a free name: the build's own name stays only with --keep-name" eq "$(ls "${S}/names" | wc -l)" "$((1 + kept))"

	retag 99 exists ${keep:+"${keep}"}
	check "retag: ${k}always colliding: exits 1" eq "${RC}" 1
	check "retag: ${k}always colliding: the bound, 5 tries" eq "${TRIES}" 5
	check "retag: ${k}always colliding: one line names the tag" grep -q "could not point ${TC} at " "${T}/out-a"
	check "retag: ${k}always colliding: the tag is not set" eq "$(tag_id "${TC}")" ""
	check "retag: ${k}always colliding: the build's own name stays only with --keep-name" eq "$(ls "${S}/names" | wc -l)" "${kept}"

	retag 99 other ${keep:+"${keep}"}
	check "retag: ${k}another error: exits 1" eq "${RC}" 1
	check "retag: ${k}another error: one try" eq "${TRIES}" 1
	check "retag: ${k}another error: the build's own name stays only with --keep-name" eq "$(ls "${S}/names" | wc -l)" "${kept}"
done

# image-history-check.sh against a stub docker whose history and inspect print
# STUB_HISTORY and STUB_INSPECT.
mkdir -p "${T}/hist-bin"
cat > "${T}/hist-bin/docker" << 'EOF'
#!/usr/bin/env bash
case $1 in
history) printf '%s\n' "${STUB_HISTORY:-}" ;;
inspect) printf '%s\n' "${STUB_INSPECT:-[{}]}" ;;
*) echo "stub docker: unexpected $1" >&2; exit 99 ;;
esac
EOF
chmod +x "${T}/hist-bin/docker"
unsets=()
for n in $(compgen -v DEVCACHE_ || true); do unsets+=(-u "${n}"); done
# hcheck <VAR=value...>: the check on one image with only the given DEVCACHE_* set; sets RC.
hcheck() {
	RC=0
	env "${unsets[@]}" PATH="${T}/hist-bin:${PATH}" "$@" "${ROOT}/scripts/image-history-check.sh" img:1 > "${T}/hout" 2>&1 || RC=$?
}
apt_run="RUN /bin/bash -euo pipefail -c if [ -s /run/secrets/apt_proxy ]; then printf 'Acquire::http::Proxy \"%s\";\\n' \"\$(cat /run/secrets/apt_proxy)\" > /etc/apt/apt.conf.d/01proxy; fi"
addr=http://cache.example.invalid:3142
hcheck STUB_HISTORY="${apt_run}"
check "history: an apt step reading a secret mount passes" eq "${RC}" 0
hcheck STUB_HISTORY="${apt_run}" DEVCACHE_APT_PROXY="${addr}" DEVCACHE_NPM_REGISTRY=http://npm.example.invalid
check "history: set cache addresses absent from the image pass" eq "${RC}" 0
hcheck STUB_HISTORY="|1 APT_PROXY=${addr} /bin/sh -c apt-get update" DEVCACHE_APT_PROXY="${addr}"
check "history: a proxy build arg fails" eq "${RC}" 1
check "history: names the marker" grep -q 'history holds APT_PROXY' "${T}/hout"
check "history: names the variable whose value it found" grep -q 'history holds the value of DEVCACHE_APT_PROXY' "${T}/hout"
check "history: never prints the address" eq "$(grep -c 'example.invalid' "${T}/hout" || true)" 0
hcheck STUB_HISTORY="RUN echo 'Acquire::http::Proxy \"${addr}\";' > /etc/apt/apt.conf.d/01proxy"
check "history: a literal apt proxy line fails" eq "${RC}" 1
hcheck STUB_HISTORY="${apt_run}" STUB_INSPECT='[{"Config":{"Env":["GOPROXY=http://go.example.invalid"]}}]'
check "config: a GOPROXY in ENV fails" eq "${RC}" 1
hcheck STUB_HISTORY="${apt_run}" STUB_INSPECT='[{"Config":{"Env":["NPM=http://npm.example.invalid"]}}]' DEVCACHE_NPM_REGISTRY=http://npm.example.invalid
check "config: a cache address under another name fails" eq "${RC}" 1
hcheck STUB_HISTORY="${apt_run}" STUB_INSPECT='[{"Config":{"Labels":{"apt":"/etc/apt/apt.conf.d/01proxy"}}}]'
check "config: 01proxy fails" eq "${RC}" 1

if [ "${FAILED}" != 0 ]; then
	echo "build-image-test: FAILED"
	exit 1
fi
echo "build-image-test: ok"
