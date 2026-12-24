#!/usr/bin/env bash
# Tests ci.yml's runner selection: the run script of preflight's `Balanced
# runner pool` step, read from the workflow itself, against a curl stub that
# answers the Actions API from files and logs every URL. Checks the pool each
# case picks (v1.85.2, ruling 1914: hosted first while this repository is
# under CI_HOSTED_SHARE; the self-hosted pool when hosted is at its share and
# the Dells are not full, which any queued self-hosted job of this
# repository makes them), that a fork
# and every event but a push to main or a pull request stay hosted with no
# call, and that preflight's runs-on and the review scope job never send an
# event the self-hosted runners refuse to them. The balancing cases run with
# CI_RUNNER_POOL=balanced; with it unset, empty or any other value every event
# is hosted with no call (ci-template v1.64). On a merge_group run every
# self-hosted list is replaced by CI_QUEUE_RUNNER_LABEL when it is a valid
# label (<label>-docker for the host-Docker list); a push to main never takes
# it (ci-template v1.68, replacing v1.67's append). In a public repository a
# queued job older than 90 s is a backlog that sends the run to the other
# pool (ci-template v1.79 two-way overflow). Needs bash and jq only.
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
# as label sets ("h" hosted, "s1" bigdisk, "s2" bigdisk-docker).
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
# bigdisk-docker (v1.82; v1.68 put mq and mq-docker in their place).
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
	local called=no
	[ -s "${T}/fake/calls.log" ] && called=yes
	if [ "${got}" != "${want}" ] || [ "${called}" != "${calls}" ]; then
		fail "${name}: picked ${got} (calls: ${called}), want ${want} (calls: ${calls}): ${log}"
	else
		pass "${name}"
	fi
}

M=refs/heads/main
# FULLH: this repository's hosted jobs at CI_HOSTED_SHARE (12), so a run
# that may go self-hosted does (v1.85.2: hosted first below the share).
FULLH="h h h h h h h h h h h h"
# The selection itself: CI_RUNNER_POOL=balanced (v1.64).
extra=(POOL=balanced)
pick "an idle repository: hosted first (v1.85.2)" hosted yes push "${M}" "" "" ""
pick "equal use: hosted first (v1.85.2)" hosted yes push "${M}" "" "" "h h h s1"
pick "hosted busier, below its share: hosted first (v1.85.2)" hosted yes push "${M}" "" "" "h h h"
pick "hosted at its share goes self-hosted" self yes push "${M}" "" "" "${FULLH}"
pick "the self-hosted pool busier goes hosted" hosted yes push "${M}" "" "" "h s1"
pick "a queued self-hosted job marks the Dells full: hosted (v1.85.2)" hosted yes push "${M}" "" "s1" "h"
pick "both full, equal queues: self-hosted" self yes push "${M}" "" "" "h h h h h h h h h h h h s1 s1 s1 s1"
pick "both full, more self-hosted queued: hosted" hosted yes push "${M}" "" "s1" "h h h h h h h h h h h h s1 s1 s1 s1"
pick "a same-repository pull request, hosted at its share" self yes pull_request refs/pull/1/merge o/r "" "${FULLH}"
pick "a same-repository pull request, hosted below its share: hosted" hosted yes pull_request refs/pull/1/merge o/r "" ""
pick "a fork pull request" hosted no pull_request refs/pull/1/merge someone/r "" ""
pick "a same-repository pull_request_target" hosted no pull_request_target "${M}" o/r "" ""
pick "a schedule run" hosted no schedule "${M}" "" "" ""
pick "a workflow_dispatch run" hosted no workflow_dispatch "${M}" "" "" ""
pick "a push to another branch" hosted no push refs/heads/topic "" "" ""
# v1.66 under balanced: a merge_group run on its queue ref is balanced like a
# same-repository pull request; off a queue ref it stays hosted with no call.
Q=refs/heads/gh-readonly-queue/main/pr-1-0123456789abcdef0123456789abcdef01234567
pick "balanced: a merge_group run, an idle repository: hosted first (v1.85.2)" hosted yes merge_group "${Q}" "" "" ""
pick "balanced: a merge_group run, hosted at its share: self-hosted" self yes merge_group "${Q}" "" "" "${FULLH}"
pick "balanced: a merge_group run, the self-hosted pool busier: hosted by the balance" hosted yes merge_group "${Q}" "" "" "h s1"
pick "balanced: a merge_group run off a queue ref stays hosted" hosted no merge_group "${M}" "" "" ""
# v1.63 under balanced: valid main-only labels take a push to main with no
# call; a label with a quote is refused and the push balances as before.
extra=(POOL=balanced ML=main-a MLD=main-b)
pick "balanced: a push to main with the main labels set takes main-a" main no push "${M}" "" "" ""
pick "balanced: a pull request does not take the main labels" self yes pull_request refs/pull/1/merge o/r "" "${FULLH}"
pick "balanced: a merge_group run does not take the main labels" self yes merge_group "${Q}" "" "" "${FULLH}"
extra=(POOL=balanced 'ML=main"a' MLD=main-b)
pick "balanced: a main label with a quote is refused, the push balances" self yes push "${M}" "" "" "${FULLH}"
# v1.79 two-way overflow (public repositories): a queued job older than OW
# (90 s) is a backlog. Self-hosted backlogged and hosted not goes hosted
# whatever the share says; hosted backlogged (counted only at the hosted
# share, v1.85.2) and self-hosted not stays hosted (v1.86.0: the hosted
# limit ramps only while hosted jobs wait; v1.79 sent it self-hosted);
# otherwise the pool choice stands. v1.85.2: the v1.62
# WAIT_LIMIT branch is gone; any queued self-hosted job marks the Dells full.
extra=(POOL=balanced PRIVATE=false)
pick "two-way overflow: self-hosted backlogged: hosted" hosted yes push "${M}" "" "s1@200" "h h h h"
pick "two-way overflow: self-hosted backlogged, hosted full: hosted" hosted yes push "${M}" "" "s2@200" "h h h h h h h h h h h h"
pick "two-way overflow: hosted backlogged below its share is no backlog: hosted first (v1.85.2)" hosted yes push "${M}" "" "h@200" "s1"
pick "two-way overflow: hosted backlogged at its share: hosted, never self-hosted (v1.86.0)" hosted yes push "${M}" "" "h@200" "h h h h h h h h h h h s1"
pick "two-way overflow: both backlogged below the hosted share: hosted" hosted yes push "${M}" "" "h@200 s1@200" "h h h h h"
pick "two-way overflow: neither backlogged, a self-hosted job queued: hosted" hosted yes push "${M}" "" "h@30 s1@30" "h h h h"
pick "two-way overflow: hosted backlogged, self-hosted full: hosted" hosted yes push "${M}" "" "h@200" "s1 s1 s1 s1"
pick "two-way overflow: a long self-hosted wait goes hosted" hosted yes push "${M}" "" "s1@700" "h h h h"
# v1.86.0: CI_HOSTED_SHARE unset is 150, so twelve hosted jobs no longer
# fill the hosted pool.
extra=(POOL=balanced PRIVATE=false HS=)
pick "CI_HOSTED_SHARE unset: twelve hosted jobs are below the share of 150: hosted" hosted yes push "${M}" "" "" "${FULLH}"
extra=(POOL=balanced PRIVATE=false OW=x)
pick "two-way overflow: an invalid OW counts as 90 s" hosted yes push "${M}" "" "s1@200" "h h h h"
extra=(POOL=balanced PRIVATE=true)
pick "two-way overflow: a private repository, self-hosted backlogged: hosted (the Dells are full)" hosted yes push "${M}" "" "s1@200" "h h h h"
pick "two-way overflow: a private repository, hosted backlogged: hosted first" hosted yes push "${M}" "" "h@200" "s1"
# v1.64: without CI_RUNNER_POOL=balanced every event is hosted with no call,
# even where the balance would pick self-hosted, and the main-only labels
# are not read.
extra=()
pick "CI_RUNNER_POOL unset: an idle repository's push to main stays hosted" hosted no push "${M}" "" "" ""
pick "CI_RUNNER_POOL unset: a same-repository pull request stays hosted" hosted no pull_request refs/pull/1/merge o/r "" ""
pick "CI_RUNNER_POOL unset: a merge_group run stays hosted" hosted no merge_group "${Q}" "" "" ""
pick "CI_RUNNER_POOL unset: a push to main with hosted busier stays hosted" hosted no push "${M}" "" "" "h h h"
extra=(ML=main-a MLD=main-b)
pick "CI_RUNNER_POOL unset: a push to main with the main labels set stays hosted" hosted no push "${M}" "" "" ""
extra=(POOL=)
pick "CI_RUNNER_POOL empty: a push to main stays hosted" hosted no push "${M}" "" "" ""
extra=(POOL=Balanced)
pick "CI_RUNNER_POOL Balanced (not the exact word): a push to main stays hosted" hosted no push "${M}" "" "" ""
extra=(POOL=hosted)
pick "CI_RUNNER_POOL hosted: a same-repository pull request stays hosted" hosted no pull_request refs/pull/1/merge o/r "" ""
# v1.82: CI_QUEUE_RUNNER_LABEL is appended to every self-hosted list of a
# merge_group run, beside its pool label (v1.68 replaced the pool label);
# a push to main, a pull request, a hosted pick, an unset, empty or invalid
# value, and a run without CI_RUNNER_POOL=balanced never take it.
extra=(POOL=balanced QL=mq)
pick "queue label: a merge_group run on the self-hosted pool asks for its pool label and mq" queue yes merge_group "${Q}" "" "" "${FULLH}"
pick "queue label: a push to main keeps the pool lists (v1.68)" self yes push "${M}" "" "" "${FULLH}"
pick "queue label: a same-repository pull request never takes it" self yes pull_request refs/pull/1/merge o/r "" "${FULLH}"
pick "queue label: a merge_group run the balance sends hosted stays hosted" hosted yes merge_group "${Q}" "" "" "h s1"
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
extra=(QL=mq)
pick "queue label without CI_RUNNER_POOL=balanced: a merge_group run stays hosted" hosted no merge_group "${Q}" "" "" ""
extra=()

# v1.76: preflight runs on ubuntu-latest on every event; it never reads
# the main-only labels, which its own step checks after runs-on is resolved.
pre=$(awk '/^  preflight:$/ { job = 1; next } job && /^    runs-on:/ { print; exit }' "${CI}")
if [ "${pre}" = "    runs-on: ubuntu-latest   # v1.76" ]; then
	pass "preflight's runs-on is ubuntu-latest on every event (v1.76)"
else
	fail "preflight's runs-on is not ubuntu-latest on every event: ${pre}"
fi
if printf '%s\n' "${pre}" | grep -q 'CI_MAIN_RUNNER_LABEL'; then
	fail "preflight's runs-on reads a main-only label before its step checks it: ${pre}"
else
	pass "preflight's runs-on reads no main-only label"
fi
if printf '%s\n' "${pre}" | grep -q 'CI_PREFLIGHT_RUNS_ON\|CI_RUNNER_POOL'; then
	fail "preflight's runs-on still reads CI_PREFLIGHT_RUNS_ON or CI_RUNNER_POOL: ${pre}"
else
	pass "preflight's runs-on reads neither CI_PREFLIGHT_RUNS_ON nor CI_RUNNER_POOL (v1.76)"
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
