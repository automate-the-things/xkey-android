#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tests ci.yml's runner selection: the run script of preflight's `Balanced
# runner pool` step, read from the workflow itself, against a curl stub that
# answers the Actions API from files and logs every URL. Checks the pool each
# case picks (ci-template v1.90.0: self-hosted while no job of this repository
# waits for the units the run would use; then hosted while no hosted job is
# queued; then the pool whose oldest job waited less, a tie self-hosted; a
# repository that is not public goes hosted only below CI_HOSTED_SHARE), that a
# fork and every event but a push to main, a pull request or a merge queue run
# stay hosted with no call, that the five light jobs' runs-on hold the exact
# CI_LIGHT_RUNNER text and no other job reads that variable, and that the
# review scope job never sends an event the self-hosted runners refuse to
# them. The balancing cases run with
# CI_RUNNER_POOL=balanced; `hosted` runs every job hosted and `self-hosted`
# every job on the pools, with no call; unset, empty or any other value
# fails the step with an ::error:: and no output (ci-template v1.86.1). On a merge_group run every
# self-hosted list is replaced by CI_QUEUE_RUNNER_LABEL when it is a valid
# label (<label>-docker for the host-Docker list); a push to main never takes
# it (ci-template v1.68, replacing v1.67's append); under balanced such a run
# takes those lists first and hosted only as the overflow (ci-template
# v1.89.0). On a pull request run and
# a push to main every self-hosted list also carries CI_PR_RUNNER_LABEL when
# it is a valid label (ci-template v1.88.0), and only a queued job with that
# label counts as waiting for the units of such a run. Needs bash and jq only.
# `make runner-select-test`.
set -euo pipefail

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
CI="${ROOT}/.github/workflows/ci.yml"
REVIEW="${ROOT}/.github/workflows/code-review.yml"
T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
fails=0
fail() { echo "FAIL: $*"; fails=$((fails + 1)); }
pass() { echo "PASS: $*"; }

# The step's run script, as the runner sees it.
awk '
	/^      - name: Balanced runner pool$/ { step = 1; next }
	step && /^        run: \|$/ { run = 1; next }
	run && /^          / { print substr($0, 11); next }
	run && /^$/ { print ""; next }
	run { exit }
' "${CI}" > "${T}/run.sh"
[ -s "${T}/run.sh" ] || { echo "runner-select-test: no Balanced runner pool run script in ${CI}"; exit 1; }

mkdir -p "${T}/bin"
cat > "${T}/bin/curl" << 'EOF'
#!/usr/bin/env bash
out=/dev/null url=""
while [ $# -gt 0 ]; do
	case $1 in
	-o) out=$2; shift 2 ;;
	-w | -H | --max-time) shift 2 ;;
	-*) shift ;;
	*) url=$1; shift ;;
	esac
done
echo "${url}" >> "${FAKE}/calls.log"
key=${url//[^A-Za-z0-9]/_}
if [ -f "${FAKE}/${key}" ]; then cp "${FAKE}/${key}" "${out}"; printf 200; else printf '{}' > "${out}"; printf 404; fi
EOF
chmod +x "${T}/bin/curl"

API=https://api.example/repos/o/r/actions
# fixture <queued jobs> <in-progress jobs>: run 7 holds every job, each given
# as label sets ("h" hosted, "s1" bigdisk, "s2" bigdisk-docker, "q1" and "q2"
# the same two with the queue label mq, "p1" and "p2" with the pull request
# label prt, "l1" a light job's: the label light and prt).
fixture() {
	rm -rf "${T}/fake"; mkdir -p "${T}/fake"; : > "${T}/fake/calls.log"
	local jobs="" l st ca now
	now=$(date -u +%s)
	for st in queued in_progress; do
		for l in ${1}; do
			# <labels>@<seconds>: the job was created that many seconds ago
			# (v1.79); without it the job has no created_at and counts 0 s.
			ca=""
			[[ ${l} == *@* ]] && ca=",\"created_at\":\"$(date -u -d "@$((now - ${l#*@}))" +%Y-%m-%dT%H:%M:%SZ)\""
			case ${l%@*} in
			h) labels='["ubuntu-latest"]' ;;
			s1) labels='["self-hosted","linux","x64","bigdisk"]' ;;
			s2) labels='["self-hosted","linux","x64","bigdisk-docker"]' ;;
			q1) labels='["self-hosted","linux","x64","bigdisk","mq"]' ;;
			q2) labels='["self-hosted","linux","x64","bigdisk-docker","mq"]' ;;
			p1) labels='["self-hosted","linux","x64","bigdisk","prt"]' ;;
			p2) labels='["self-hosted","linux","x64","bigdisk-docker","prt"]' ;;
			l1) labels='["self-hosted","linux","x64","light","prt"]' ;;
			esac
			jobs="${jobs:+${jobs},}{\"run_id\":7,\"status\":\"${st}\",\"labels\":${labels}${ca}}"
		done
		shift
	done
	put() { local k=${1//[^A-Za-z0-9]/_}; printf '%s' "$2" > "${T}/fake/${k}"; }
	put "${API}/runs?status=queued&per_page=100&page=1" '{"total_count":0,"workflow_runs":[]}'
	put "${API}/runs?status=in_progress&per_page=100&page=1" '{"total_count":1,"workflow_runs":[{"id":7}]}'
	local n; n=$(jq -n "[${jobs}] | length")
	put "${API}/runs/7/jobs?filter=latest&per_page=100&page=1" "{\"total_count\":${n},\"jobs\":[${jobs}]}"
}

# pick <name> <want: hosted|self> <calls: yes|no> <event> <ref> <head repo> <queued> <in progress>
# The step also gets every NAME=value in the array extra: POOL (the
# CI_RUNNER_POOL variable), ML and MLD (the main-only labels), QL (the
# queue label, v1.67, v1.68). ML and MLD are empty otherwise, as the runner
# passes an unset repository variable; POOL and QL are left out of the
# environment altogether. want main: the main-only label main-a; queue:
# the queue label mq appended to each pool list, beside bigdisk and
# bigdisk-docker (v1.82; v1.68 put mq and mq-docker in their place). PL (the
# pull request label, v1.88.0) is passed and left out like QL; want pr: its
# label prt appended to each pool list. The step's log stays in ${T}/log.
extra=()
pick() {
	local name=$1 want=$2 calls=$3
	fixture "$7" "$8"
	: > "${T}/out"
	local log
	log=$(env -i PATH="${T}/bin:${PATH}" FAKE="${T}/fake" RUNNER_TEMP="${T}" GITHUB_OUTPUT="${T}/out" \
		SERVER=https://github.com EVENT="$4" REF="$5" HEAD_REPO="$6" REPO=o/r API="${API}" RUN_ID=1000 \
		JOB_TOKEN=t HS=12 C1=4 C2=4 ML= MLD= ${extra[@]+"${extra[@]}"} bash -eo pipefail "${T}/run.sh" 2>&1) || { fail "${name}: the step exited non-zero: ${log}"; return; }
	local got=other
	grep -qx 'runner="ubuntu-latest"' "${T}/out" && got=hosted
	grep -qx 'runner=\["self-hosted","linux","x64","main-a"\]' "${T}/out" && got=main
	grep -q '^runner=\["self-hosted","linux","x64","bigdisk"\]$' "${T}/out" && got=self
	grep -qx 'runner=\["self-hosted","linux","x64","bigdisk","mq"\]' "${T}/out" &&
		grep -qx 'runner_docker=\["self-hosted","linux","x64","bigdisk-docker","mq"\]' "${T}/out" && got=queue
	grep -qx 'runner=\["self-hosted","linux","x64","bigdisk","prt"\]' "${T}/out" &&
		grep -qx 'runner_docker=\["self-hosted","linux","x64","bigdisk-docker","prt"\]' "${T}/out" && got=pr
	printf '%s\n' "${log}" > "${T}/log"
	local called=no
	[ -s "${T}/fake/calls.log" ] && called=yes
	if [ "${got}" != "${want}" ] || [ "${called}" != "${calls}" ]; then
		fail "${name}: picked ${got} (calls: ${called}), want ${want} (calls: ${calls}): ${log}"
	else
		pass "${name}"
	fi
}

# last_has <name> <file: log|out> <text>, last_lacks: the last pick's file
# has, or does not have, a line with the text.
last_has() { if grep -qF -- "$3" "${T}/$2"; then pass "$1"; else fail "$1: no '$3' in: $(cat "${T}/$2")"; fi; }
last_lacks() { if grep -qF -- "$3" "${T}/$2"; then fail "$1: '$3' in: $(cat "${T}/$2")"; else pass "$1"; fi; }

# The reasons of the measured choice (v1.90.0), as the step prints them.
OWN="own runners free (v1.90.0)" HFREE="hosted free (v1.90.0)"
SHARE="hosted share used (v1.90.0)" BOTHW="both pools wait (v1.90.0)"
# why_pick <reason> <pick's arguments>: pick, and the log gives the reason.
why_pick() {
	local why=$1
	shift
	pick "$@"
	last_has "$1: the log gives the reason" log "${why}"
}

# refuse <name> <want message> <event> <ref> <head repo>: v1.86.1, the step
# exits non-zero with an ::error:: naming the value, writes no output and
# makes no call.
refuse() {
	local name=$1 msg=$2
	fixture "" ""
	: > "${T}/out"
	local log rc=0
	log=$(env -i PATH="${T}/bin:${PATH}" FAKE="${T}/fake" RUNNER_TEMP="${T}" GITHUB_OUTPUT="${T}/out" \
		SERVER=https://github.com EVENT="$3" REF="$4" HEAD_REPO="$5" REPO=o/r API="${API}" RUN_ID=1000 \
		JOB_TOKEN=t HS=12 C1=4 C2=4 ML= MLD= ${extra[@]+"${extra[@]}"} bash -eo pipefail "${T}/run.sh" 2>&1) || rc=$?
	if [ "${rc}" = 0 ] || [ -s "${T}/out" ] || [ -s "${T}/fake/calls.log" ] ||
		! printf '%s\n' "${log}" | grep -q '^::error::' || ! printf '%s\n' "${log}" | grep -qF -- "${msg}"; then
		fail "${name}: want a failed step with an ::error:: naming ${msg}, no output, no call (exit ${rc}): ${log}"
	else
		pass "${name}"
	fi
}

M=refs/heads/main
# FULLH: this repository's hosted jobs at CI_HOSTED_SHARE (12), none queued.
# Nothing waits for the self-hosted units then, so the run goes there.
FULLH="h h h h h h h h h h h h"
# The selection itself: CI_RUNNER_POOL=balanced (v1.64), the measured choice
# (v1.90.0). PRIVATE is not passed here, which reads as not public.
extra=(POOL=balanced)
why_pick "${OWN}" "an idle repository: self-hosted" self yes push "${M}" "" "" ""
why_pick "${OWN}" "both pools in use, nothing queued: self-hosted" self yes push "${M}" "" "" "h h h s1"
why_pick "${OWN}" "hosted in use below its share, nothing queued: self-hosted" self yes push "${M}" "" "" "h h h"
why_pick "${OWN}" "hosted at its share, nothing queued: self-hosted" self yes push "${M}" "" "" "${FULLH}"
why_pick "${OWN}" "the self-hosted pool busier, nothing queued: self-hosted" self yes push "${M}" "" "" "h s1"
why_pick "${HFREE}" "a queued self-hosted job, no hosted job queued: hosted" hosted yes push "${M}" "" "s1" "h"
why_pick "${OWN}" "both pools at their limits, nothing queued: self-hosted, the caps do not decide" self yes push "${M}" "" "" "${FULLH} s1 s1 s1 s1"
why_pick "${SHARE}" "visibility not read, hosted at its share, a self-hosted job queued: self-hosted" self yes push "${M}" "" "s1" "${FULLH} s1 s1 s1 s1"
pick "a same-repository pull request, nothing queued: self-hosted" self yes pull_request refs/pull/1/merge o/r "" "${FULLH}"
pick "a same-repository pull request, a self-hosted job queued: hosted" hosted yes pull_request refs/pull/1/merge o/r "s1" ""
pick "a fork pull request" hosted no pull_request refs/pull/1/merge someone/r "" ""
pick "a same-repository pull_request_target" hosted no pull_request_target "${M}" o/r "" ""
pick "a schedule run" hosted no schedule "${M}" "" "" ""
pick "a workflow_dispatch run" hosted no workflow_dispatch "${M}" "" "" ""
pick "a push to another branch" hosted no push refs/heads/topic "" "" ""
# v1.66 under balanced: a merge_group run on its queue ref is balanced like a
# same-repository pull request; off a queue ref it stays hosted with no call.
Q=refs/heads/gh-readonly-queue/main/pr-1-0123456789abcdef0123456789abcdef01234567
why_pick "${OWN}" "balanced: a merge_group run, an idle repository: self-hosted" self yes merge_group "${Q}" "" "" ""
why_pick "${OWN}" "balanced: a merge_group run, hosted at its share, nothing queued: self-hosted" self yes merge_group "${Q}" "" "" "${FULLH}"
why_pick "${HFREE}" "balanced: a merge_group run, a self-hosted job queued: hosted by the balance" hosted yes merge_group "${Q}" "" "s1" "h s1"
pick "balanced: a merge_group run off a queue ref stays hosted" hosted no merge_group "${M}" "" "" ""
# v1.63 under balanced: valid main-only labels take a push to main with no
# call; a label with a quote is refused and the push balances as before.
extra=(POOL=balanced ML=main-a MLD=main-b)
pick "balanced: a push to main with the main labels set takes main-a" main no push "${M}" "" "" ""
pick "balanced: a pull request does not take the main labels" self yes pull_request refs/pull/1/merge o/r "" "${FULLH}"
pick "balanced: a merge_group run does not take the main labels" self yes merge_group "${Q}" "" "" "${FULLH}"
extra=(POOL=balanced 'ML=main"a' MLD=main-b)
pick "balanced: a main label with a quote is refused, the push balances" self yes push "${M}" "" "" "${FULLH}"
# v1.90.0 in a public repository: the queues alone decide, not the share or the
# caps. It replaces v1.79's two-way overflow and v1.85.2's hosted first.
extra=(POOL=balanced PRIVATE=false)
why_pick "${OWN}" "measured: public, nothing in flight: self-hosted" self yes push "${M}" "" "" ""
why_pick "${HFREE}" "measured: a self-hosted job queued, no hosted one: hosted" hosted yes push "${M}" "" "s1@200" "h h h h"
why_pick "${HFREE}" "measured: the same on bigdisk-docker, hosted at its share: hosted, the share does not decide" hosted yes push "${M}" "" "s2@200" "${FULLH}"
why_pick "${OWN}" "measured: only a hosted job queued: self-hosted" self yes push "${M}" "" "h@200" "s1"
why_pick "${OWN}" "measured: only a hosted job queued, the self-hosted cap reached: self-hosted" self yes push "${M}" "" "h@200" "s1 s1 s1 s1"
why_pick "${BOTHW}" "measured: both wait, hosted the shorter: hosted" hosted yes push "${M}" "" "s1@300 h@30" ""
why_pick "${BOTHW}" "measured: both wait, self-hosted the shorter: self-hosted" self yes push "${M}" "" "s1@30 h@300" ""
why_pick "${BOTHW}" "measured: both wait the same time: self-hosted" self yes push "${M}" "" "h@200 s1@200" "h h h h h"
why_pick "${BOTHW}" "measured: the longer of the two self-hosted waits counts (bigdisk-docker): hosted" hosted yes push "${M}" "" "s1@20 s2@400 h@200" ""
why_pick "${BOTHW}" "measured: the longer of the two self-hosted waits counts (bigdisk): hosted" hosted yes push "${M}" "" "s2@20 s1@400 h@200" ""
why_pick "${BOTHW}" "measured: the oldest job decides, not the number queued: self-hosted" self yes push "${M}" "" "s2@30 s2@30 s2@30 s2@30 h@300" ""
why_pick "${OWN}" "measured: an old self-hosted job in progress is no wait: self-hosted" self yes push "${M}" "" "" "s2@9000"
# v1.86.1: under balanced CI_HOSTED_SHARE, CI_SELF_HOSTED_BIGDISK and
# CI_SELF_HOSTED_BIGDISK_DOCKER are required: unset, 0 or not a whole number
# fails the step (v1.86.0 read an unset share as 150).
extra=(POOL=balanced PRIVATE=false HS=)
refuse "CI_HOSTED_SHARE unset under balanced: the step fails" "needs CI_HOSTED_SHARE, a whole number above 0; it is ''" push "${M}" ""
extra=(POOL=balanced PRIVATE=false C1=0)
refuse "CI_SELF_HOSTED_BIGDISK 0 under balanced: the step fails" "needs CI_SELF_HOSTED_BIGDISK, a whole number above 0; it is '0'" push "${M}" ""
extra=(POOL=balanced PRIVATE=false C2=ten)
refuse "CI_SELF_HOSTED_BIGDISK_DOCKER not a number under balanced: the step fails" "needs CI_SELF_HOSTED_BIGDISK_DOCKER, a whole number above 0; it is 'ten'" push "${M}" ""
# OW is read by the merge queue overflow alone (v1.89.0).
extra=(POOL=balanced PRIVATE=false QL=mq OW=x)
pick "an invalid OW counts as 90 s: a queue job queued 200 s: hosted" hosted yes merge_group "${Q}" "" "q1@200" ""
pick "an invalid OW counts as 90 s: a queue job queued 30 s: the queue lists" queue yes merge_group "${Q}" "" "q1@30" ""
# v1.90.0: a repository that is not public goes hosted only below its share.
extra=(POOL=balanced PRIVATE=true)
why_pick "${HFREE}" "a private repository below its hosted share, a self-hosted job queued: hosted" hosted yes push "${M}" "" "s1@200" "h h h h"
why_pick "${SHARE}" "a private repository at its hosted share, a self-hosted job queued: self-hosted" self yes push "${M}" "" "s1@200" "${FULLH}"
why_pick "${SHARE}" "a private repository, both wait, hosted the shorter but at its share: self-hosted" self yes push "${M}" "" "s1@300 h@30" "h h h h h h h h h h h"
why_pick "${BOTHW}" "a private repository below its hosted share, both wait, hosted the shorter: hosted" hosted yes push "${M}" "" "s1@300 h@30" "h h h h"
why_pick "${OWN}" "a private repository, only a hosted job queued: self-hosted" self yes push "${M}" "" "h@200" "s1"
# v1.86.1 (owner order 12-11, ruling 1959): CI_RUNNER_POOL is hosted,
# self-hosted or balanced. Unset, empty or any other value fails the step
# with an ::error:: naming it, no output and no call, on every event (v1.64
# ran such a run hosted).
POOLERR="is not hosted, self-hosted or balanced"
extra=()
refuse "CI_RUNNER_POOL unset: a push to main fails" "CI_RUNNER_POOL='' ${POOLERR}" push "${M}" ""
refuse "CI_RUNNER_POOL unset: a same-repository pull request fails" "CI_RUNNER_POOL='' ${POOLERR}" pull_request refs/pull/1/merge o/r
refuse "CI_RUNNER_POOL unset: a merge_group run fails" "CI_RUNNER_POOL='' ${POOLERR}" merge_group "${Q}" ""
refuse "CI_RUNNER_POOL unset: a fork's pull request fails too" "CI_RUNNER_POOL='' ${POOLERR}" pull_request refs/pull/1/merge someone/r
extra=(ML=main-a MLD=main-b)
refuse "CI_RUNNER_POOL unset: a push to main with the main labels set fails" "CI_RUNNER_POOL='' ${POOLERR}" push "${M}" ""
extra=(POOL=)
refuse "CI_RUNNER_POOL empty: a push to main fails" "CI_RUNNER_POOL='' ${POOLERR}" push "${M}" ""
extra=(POOL=Balanced)
refuse "CI_RUNNER_POOL Balanced (not the exact word): fails" "CI_RUNNER_POOL='Balanced' ${POOLERR}" push "${M}" ""
extra=(POOL=selfhosted)
refuse "CI_RUNNER_POOL selfhosted: fails" "CI_RUNNER_POOL='selfhosted' ${POOLERR}" push "${M}" ""
extra=('POOL=hosted ')
refuse "CI_RUNNER_POOL with a trailing space: fails" "CI_RUNNER_POOL='hosted?' ${POOLERR}" push "${M}" ""
# hosted: every job hosted with no call, even where the balance would pick
# self-hosted; the caps and the main-only labels are not read.
extra=(POOL=hosted)
pick "CI_RUNNER_POOL hosted: a same-repository pull request stays hosted" hosted no pull_request refs/pull/1/merge o/r "" ""
pick "CI_RUNNER_POOL hosted: a push to main with hosted at its share stays hosted" hosted no push "${M}" "" "" "${FULLH}"
pick "CI_RUNNER_POOL hosted: a merge_group run with hosted at its share stays hosted" hosted no merge_group "${Q}" "" "" "${FULLH}"
extra=(POOL=hosted HS= C1= C2= ML=main-a MLD=main-b QL=mq)
pick "CI_RUNNER_POOL hosted: the caps, main labels and queue label are not read" hosted no push "${M}" "" "" ""
# self-hosted: every job on the pools with no call, even where the balance
# would pick hosted; the caps are not read; a fork and a refused event stay
# hosted; the main-only and queue labels still apply.
extra=(POOL=self-hosted HS= C1= C2=)
pick "CI_RUNNER_POOL self-hosted: an idle repository's push to main runs self-hosted" self no push "${M}" "" "" ""
pick "CI_RUNNER_POOL self-hosted: a same-repository pull request with the pools busy runs self-hosted" self no pull_request refs/pull/1/merge o/r "" "s1 s1 s1 s1 s2 s2 s2 s2"
pick "CI_RUNNER_POOL self-hosted: a fork's pull request stays hosted" hosted no pull_request refs/pull/1/merge someone/r "" ""
pick "CI_RUNNER_POOL self-hosted: a schedule run stays hosted" hosted no schedule "${M}" "" "" ""
extra=(POOL=self-hosted QL=mq)
pick "CI_RUNNER_POOL self-hosted: a merge_group run takes the pool lists and the queue label" queue no merge_group "${Q}" "" "" ""
extra=(POOL=self-hosted ML=main-a MLD=main-b)
pick "CI_RUNNER_POOL self-hosted: a push to main with the main labels set takes main-a" main no push "${M}" "" "" ""
# v1.82: CI_QUEUE_RUNNER_LABEL is appended to every self-hosted list of a
# merge_group run, beside its pool label (v1.68 replaced the pool label);
# a push to main, a pull request, a hosted pick, an unset, empty or invalid
# value, and a run without CI_RUNNER_POOL=balanced never take it.
extra=(POOL=balanced QL=mq)
pick "queue label: a merge_group run on the self-hosted pool asks for its pool label and mq" queue yes merge_group "${Q}" "" "" "${FULLH}"
pick "queue label: a push to main keeps the pool lists (v1.68)" self yes push "${M}" "" "" "${FULLH}"
pick "queue label: a same-repository pull request never takes it" self yes pull_request refs/pull/1/merge o/r "" "${FULLH}"
pick "queue label: a merge_group run, a self-hosted job without the label queued: the queue lists, not hosted (v1.89.0; hosted before it)" queue yes merge_group "${Q}" "" "s1" "h s1"
pick "queue label: a fork's pull request stays hosted" hosted no pull_request refs/pull/1/merge someone/r "" ""
extra=(POOL=balanced QL=mq ML=main-a MLD=main-b)
pick "queue label: a push to main keeps the main-only lists, no queue label (v1.68)" main no push "${M}" "" "" ""
pick "queue label: a merge_group run with the main labels set takes the queue lists only" queue yes merge_group "${Q}" "" "" "${FULLH}"
extra=(POOL=balanced 'QL=m"q')
pick "queue label with a quote on a push to main: never read, the pool lists" self yes push "${M}" "" "" "${FULLH}"
extra=(POOL=balanced QL=)
pick "queue label empty: a merge_group run is unchanged" self yes merge_group "${Q}" "" "" "${FULLH}"
extra=(POOL=balanced 'QL=m"q')
pick "queue label with a quote: refused, a merge_group run is unchanged" self yes merge_group "${Q}" "" "" "${FULLH}"
extra=(POOL=hosted QL=mq)
pick "queue label under CI_RUNNER_POOL=hosted: a merge_group run stays hosted" hosted no merge_group "${Q}" "" "" ""
extra=(QL=mq)
refuse "queue label without CI_RUNNER_POOL: a merge_group run fails" "CI_RUNNER_POOL='' is not hosted, self-hosted or balanced" merge_group "${Q}" ""
# v1.88.0: CI_PR_RUNNER_LABEL is appended to every self-hosted list of a pull
# request run and of a push to main, beside its pool label. A merge_group run,
# a hosted pick, the main-only lists, and an unset, empty or invalid value
# never take it. A pull_request_target run is always hosted, so only its
# warning shows that it reads the value.
extra=(POOL=balanced PL=prt)
pick "pull request label: a same-repository pull request asks for its pool label and prt" pr yes pull_request refs/pull/1/merge o/r "" "${FULLH}"
last_has "pull request label: the notice names the event and the variable" log "a pull_request run; every self-hosted job of this run runs only on a runner with its pool label and the label prt from CI_PR_RUNNER_LABEL"
pick "pull request label: a push to main asks for its pool label and prt" pr yes push "${M}" "" "" "${FULLH}"
pick "pull request label: a merge_group run never takes it" self yes merge_group "${Q}" "" "" "${FULLH}"
last_lacks "pull request label: a merge_group run's docker list has no prt" out prt
pick "pull request label: a pull request the balance sends hosted stays hosted" hosted yes pull_request refs/pull/1/merge o/r "p1" ""
last_has "pull request label: the docker list stays hosted too" out 'runner_docker="ubuntu-latest"'
# v1.90.0: only a queued job that asks for the run's own label waits for its
# units; without a label every self-hosted job on the pools counts.
why_pick "${HFREE}" "pull request label: a queued job with the label on bigdisk-docker counts: hosted" hosted yes pull_request refs/pull/1/merge o/r "p2@20" ""
why_pick "${OWN}" "pull request label: a queued job of the merge queue units does not count: self-hosted" pr yes pull_request refs/pull/1/merge o/r "q2@900" ""
last_has "pull request label: the log counts no queued job then" log "(0 self-hosted queued)"
why_pick "${OWN}" "pull request label: a queued job with no extra label does not count: self-hosted" pr yes pull_request refs/pull/1/merge o/r "s1@900" ""
why_pick "${OWN}" "pull request label: a queued light job is no wait for the heavy units: self-hosted" pr yes pull_request refs/pull/1/merge o/r "l1@900" ""
why_pick "${BOTHW}" "pull request label: another label's wait is not read as this run's: self-hosted" pr yes pull_request refs/pull/1/merge o/r "q1@900 p1@20 h@300" ""
pick "pull request label: a fork's pull request stays hosted" hosted no pull_request refs/pull/1/merge someone/r "" ""
pick "pull request label: a pull_request_target run stays hosted" hosted no pull_request_target "${M}" o/r "" ""
pick "pull request label: a push to another branch stays hosted" hosted no push refs/heads/topic "" "" ""
extra=(POOL=self-hosted PL=prt)
pick "pull request label under CI_RUNNER_POOL=self-hosted: a pull request takes it" pr no pull_request refs/pull/1/merge o/r "" ""
pick "pull request label under CI_RUNNER_POOL=self-hosted: a push to main takes it" pr no push "${M}" "" "" ""
extra=(POOL=hosted PL=prt)
pick "pull request label under CI_RUNNER_POOL=hosted: a pull request stays hosted" hosted no pull_request refs/pull/1/merge o/r "" "${FULLH}"
extra=(POOL=balanced PL=prt QL=mq)
pick "both labels: a merge_group run takes the queue label only" queue yes merge_group "${Q}" "" "" "${FULLH}"
last_has "both labels: the merge_group notice names the queue variable" log "a merge_group run; every self-hosted job of this run runs only on a runner with its pool label and the queue runner label mq from CI_QUEUE_RUNNER_LABEL"
pick "both labels: a pull request takes the pull request label only" pr yes pull_request refs/pull/1/merge o/r "" "${FULLH}"
extra=(POOL=balanced PL=prt ML=main-a MLD=main-b)
pick "pull request label: a push to main with the main labels set keeps the main-only lists" main no push "${M}" "" "" ""
last_has "pull request label: the main-only docker list is unchanged" out 'runner_docker=["self-hosted","linux","x64","main-b"]'
extra=(POOL=balanced PL=)
pick "pull request label empty: a pull request is unchanged" self yes pull_request refs/pull/1/merge o/r "" "${FULLH}"
last_lacks "pull request label empty: no warning" log CI_PR_RUNNER_LABEL
extra=(POOL=balanced 'PL=p"r')
PLWARN="::warning::runner selection: CI_PR_RUNNER_LABEL='p?r' is not a runner label"
pick "pull request label with a quote: refused, a pull request is unchanged" self yes pull_request refs/pull/1/merge o/r "" "${FULLH}"
last_has "pull request label with a quote: a pull request gives the warning" log "${PLWARN}"
pick "pull request label with a quote: refused, a push to main is unchanged" self yes push "${M}" "" "" "${FULLH}"
last_has "pull request label with a quote: a push to main gives the warning" log "${PLWARN}"
pick "pull request label with a quote: a pull_request_target run stays hosted" hosted no pull_request_target "${M}" o/r "" ""
last_has "pull request label with a quote: a pull_request_target run gives the warning" log "${PLWARN}"
pick "pull request label with a quote on a merge_group run: never read" self yes merge_group "${Q}" "" "" "${FULLH}"
last_lacks "pull request label with a quote on a merge_group run: no warning" log CI_PR_RUNNER_LABEL
# v1.89.0: under balanced a merge_group run with a valid queue label takes the
# merge queue runners first, whatever the hosted share, the caps and the other
# events' self-hosted jobs say. Hosted is the overflow: only when a job that
# asks for the queue label has waited past OW (90 s) and longer than the oldest
# queued hosted job. No label, or another event: unchanged.
# mq_pick <name> <want> <log text or ""> <text the log must not have> <queued> <in progress>
MF="merge queue units first (v1.89.0)" MO="merge queue overflow (v1.89.0)"
mq_pick() {
	pick "$1" "$2" yes merge_group "${Q}" "" "$5" "$6"
	[ -z "$3" ] || last_has "$1: the log gives the reason" log "$3"
	last_lacks "$1: no other reason" log "$4"
}
extra=(POOL=balanced PRIVATE=false QL=mq)
mq_pick "queue first M1: nothing runs anywhere: the queue lists" queue "${MF}" "${OWN}" "" ""
mq_pick "queue first M2: both caps reached and jobs of other events queued there: still the queue lists" queue "${MF}" "${OWN}" \
	"s1 s1 s1 s2 s2 s2 s2 s2" "s1 s1 s1 s1 s2 s2 s2 s2"
mq_pick "queue first M3: a pool job without the queue label queued 900 s: still the queue lists" queue "${MF}" "${HFREE}" "s1@900" ""
last_lacks "queue first M3: it is no queue wait" log "${MO}"
mq_pick "queue first M4: a queue job queued 900 s, no hosted job queued: hosted, the overflow" hosted "${MO}" "${MF}" "q2@900" ""
last_has "queue first M4: the docker list is hosted too" out 'runner_docker="ubuntu-latest"'
mq_pick "queue first M4b: the same on the plain queue list" hosted "${MO}" "${MF}" "q1@900" ""
mq_pick "queue first M5: a queue job queued 30 s: the queue lists" queue "${MF}" "${MO}" "q2@30" ""
mq_pick "queue first M6: a queue job queued 900 s, a hosted job 7200 s: the queue lists, the shorter wait" queue "${MF}" "${MO}" "q2@900 h@7200" ""
mq_pick "queue first M7: an old queue job in progress is no wait: the queue lists" queue "${MF}" "${MO}" "" "q2@9000"
extra=(POOL=balanced PRIVATE=false)
mq_pick "queue first M8: the label unset, a self-hosted job queued: hosted by the measured choice" hosted "${HFREE}" "merge queue " "s1" "h h"
extra=(POOL=balanced PRIVATE=false QL=mq)
why_pick "${HFREE}" "queue first M9: a pull request, the queue label set, a self-hosted job queued: hosted by the measured choice" hosted yes pull_request refs/pull/1/merge o/r "s1" "h h"
last_lacks "queue first M9: no queue reason" log "merge queue "
# The step's counts take QEXTRA, which is the pull request label here.
extra=(POOL=balanced PRIVATE=false QL=mq PL=prt)
why_pick "${HFREE}" "queue first: a pull request with its own label set, a job with it queued past OW: hosted by the measured choice" hosted yes pull_request refs/pull/1/merge o/r "p1@900" "h h"
last_lacks "queue first: a pull request with its own label set: no queue reason" log "merge queue "
extra=(POOL=hosted PRIVATE=false QL=mq)
pick "queue first M10: CI_RUNNER_POOL=hosted: every job hosted, no count" hosted no merge_group "${Q}" "" "" ""
last_lacks "queue first M10: no queue reason" log "${MF}"
extra=(POOL=balanced PRIVATE=false 'QL=bad","x')
mq_pick "queue first M11: an invalid label, a self-hosted job queued: hosted by the measured choice" hosted "${HFREE}" "${MF}" "s1" "h h"
extra=()
# The cases above pass PL themselves; the step must read it from the variable.
if grep -qF '          PL: ${{ vars.CI_PR_RUNNER_LABEL }} ' "${CI}"; then
	pass "pull request label: the step reads PL from CI_PR_RUNNER_LABEL"
else
	fail "pull request label: the step does not read PL from CI_PR_RUNNER_LABEL"
fi

# v1.90.0: the five light jobs' runs-on is exactly LIGHT, then the value the
# job had before: CI_LIGHT_RUNNER names an own unit only under balanced, on a
# push to main, a merge_group run or a same-repository pull request, and only
# from three literals; unset, or for a fork, the old value holds
# (merge-queue-tests.py L8 evaluates it event by event). preflight never reads
# the main-only labels, which its own step checks after runs-on is resolved.
LIGHT=$(
	cat << 'EOF'
github.server_url == 'https://github.com' && vars.CI_RUNNER_POOL == 'balanced' && (github.event_name == 'merge_group' || github.event_name == 'push' && github.ref == 'refs/heads/main' || github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository) && contains(fromJSON('["light","bigdisk","bigdisk-docker"]'), vars.CI_LIGHT_RUNNER) && fromJSON(format('["self-hosted","linux","x64","{0}","pr-tier"]', vars.CI_LIGHT_RUNNER)) ||
EOF
)
runs_on() { awk -v job="  $1:" '$0 == job { on = 1; next } on && /^    runs-on:/ { print; exit }' "${CI}"; }
LIGHT_JOBS="preflight template-harness gitleaks ci-gate queue-sweep"
for job in ${LIGHT_JOBS}; do
	note="v1.90.0: a light job"
	case ${job} in
	preflight | gitleaks) old="'ubuntu-latest'" ;;
	template-harness)
		old="github.server_url == 'https://github.com' && 'ubuntu-latest' || 'bigdisk'"
		note="${note}, python3 on the runner"
		;;
	ci-gate) old="github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner || '\"ubuntu-latest\"') || 'ci-gate'" ;;
	queue-sweep)
		old="'ubuntu-latest'"
		note="${note}, API calls only"
		;;
	esac
	got=$(runs_on "${job}")
	if [ "${got}" = "    runs-on: \${{ ${LIGHT} ${old} }}   # ${note}" ]; then
		pass "${job}'s runs-on is the light runner text, then its old value"
	else
		fail "${job}'s runs-on is not the light runner text, then its old value: ${got}"
	fi
done
# Outside comments the variable is read on those five lines alone, whatever
# the case of its name (expression names ignore case).
readers=$(awk '/^  [A-Za-z_][A-Za-z0-9_-]*:/ { job = $1; sub(/:.*/, "", job) }
	!/^ *#/ && tolower($0) ~ /ci_light_runner/ { printf "%s%s", sep, job; sep = " " }' "${CI}")
if [ "${readers}" = "${LIGHT_JOBS}" ]; then
	pass "the light jobs, and no other job, read CI_LIGHT_RUNNER"
else
	fail "CI_LIGHT_RUNNER is not read by the light jobs alone, once each: ${readers}"
fi
pre=$(runs_on preflight)
if printf '%s\n' "${pre}" | grep -q 'CI_MAIN_RUNNER_LABEL'; then
	fail "preflight's runs-on reads a main-only label before its step checks it: ${pre}"
else
	pass "preflight's runs-on reads no main-only label"
fi
if printf '%s\n' "${pre/"${LIGHT}"/}" | grep -q 'CI_PREFLIGHT_RUNS_ON\|CI_RUNNER_POOL'; then
	fail "preflight's runs-on still reads CI_PREFLIGHT_RUNS_ON or CI_RUNNER_POOL after the light runner text: ${pre}"
else
	pass "preflight's runs-on reads neither CI_PREFLIGHT_RUNS_ON nor CI_RUNNER_POOL after the light runner text (v1.76, v1.90.0)"
fi
# The review scope job runs on pull_request_target, which the self-hosted
# runners refuse: it stays hosted on github.com.
scope=$(awk '/^  scope:$/ { job = 1; next } job && /^    runs-on:/ { print; exit }' "${REVIEW}")
if [ "${scope}" = "    runs-on: \${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'bigdisk' }}" ]; then
	pass "the review scope job stays on ubuntu-latest on github.com"
else
	fail "the review scope job's runs-on is not ubuntu-latest on github.com: ${scope}"
fi

[ "${fails}" = 0 ] || { echo "runner-select-test: ${fails} failed"; exit 1; }
echo "runner-select-test: all passed"
