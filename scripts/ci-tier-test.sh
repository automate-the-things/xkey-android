#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tests ci.yml's tiers (ci-template v1.67, v1.70): integration is the full
# tier, so a pull request runs it only when labelled ci:full, and never a
# docs-only, draft or held one; CI Gate, its run scripts read from the
# workflow itself, passes a skipped integration only when the full tier is
# not selected, and (v1.70) reports a held pull request run in its own step,
# `Report a held run (v1.70)`, which runs only when preflight succeeded and
# passes only under CI_MERGE_QUEUE `true`; the fail-closed step runs only
# when that step skipped and has no held branch. (v1.76) INTEGRATION_PATTERN
# misses docs-only and app/src-only changes and hits the image, compose,
# Makefile, Gradle build and workflow files.
# Needs bash only. `make ci-tier-test`.
set -euo pipefail

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
CI="${ROOT}/.github/workflows/ci.yml"
T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
fails=0
fail() { echo "FAIL: $*"; fails=$((fails + 1)); }
pass() { echo "PASS: $*"; }

# The integration job's if:.
tier="(github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'ci:full'))"
# v1.85.2: the status terms after the tier's, so a skipped need never skips it silently.
want="if: \${{ ${tier} && !github.event.pull_request.draft && needs.preflight.outputs.hold == '' && needs.preflight.outputs.docs_only != 'true' && needs.preflight.outputs.integration_paths != 'false' && needs.preflight.outputs.proof == '' && !cancelled() && needs.preflight.result == 'success' && needs.integration-image.result == 'success' }}"
got=$(awk '/^  integration:$/ { job = 1; next } job && /^    if:/ { sub(/^    /, ""); print; exit }' "${CI}")
if [ "${got}" = "${want}" ]; then
	pass "integration runs on the full tier only, never on a docs-only, draft or held PR"
else
	fail "integration's if: is ${got}, want ${want}"
fi
got=$(grep -m1 '^  CI_FULL_TIER:' "${CI}" || true)
if [ "${got}" = "  CI_FULL_TIER: \${{ ${tier} }}" ]; then
	pass "CI_FULL_TIER is the integration job's tier expression"
else
	fail "CI_FULL_TIER is ${got}, want the integration job's ${tier}"
fi

# CI Gate's run script, with the needs results filled in per case.
awk '
	/^      - name: Fail closed on any non-success$/ { step = 1; next }
	step && /^        run: \|$/ { run = 1; next }
	run && /^          / { print substr($0, 11); next }
	run && /^$/ { print ""; next }
	run { exit }
' "${CI}" > "${T}/gate.tmpl"
[ -s "${T}/gate.tmpl" ] || { echo "ci-tier-test: no CI Gate run script in ${CI}"; exit 1; }

# gate <name> <want: pass|fail> <docs only> <integration result> [full tier]
#      [preflight result] [other jobs' result]
gate() {
	sed -e "s/\${{ needs\.integration\.result }}/$4/" \
		-e "s/\${{ needs\.preflight\.result }}/${6:-success}/" \
		-e 's/\${{ needs\.soak\.result }}/skipped/' \
		-e "s/\${{ needs\.[a-z-]*\.result }}/${7:-success}/g" "${T}/gate.tmpl" > "${T}/gate.sh"
	local rc=0 out
	out=$(env -i PATH="${PATH}" DOCS_ONLY="$3" FULL_TIER="${5:-true}" \
		DISPATCH=false DRAFT=false bash -e "${T}/gate.sh" 2>&1) || rc=$?
	local got=pass
	[ "${rc}" = 0 ] || got=fail
	if [ "${got}" = "$2" ]; then pass "$1"; else fail "$1: gate ${got}, want $2: ${out}"; fi
	OUT=${out}
}
gate "a full-tier run with integration green passes" pass false success
gate "a full-tier run with integration skipped fails" fail false skipped
gate "a full-tier run with integration failed fails" fail false failure
gate "a fast-tier PR with integration skipped passes" pass false skipped false
gate "a fast-tier PR with integration failed fails" fail false failure false
gate "a docs-only PR with integration skipped passes" pass true skipped false
# v1.70: the fail-closed step has no held branch: a run whose every job but
# preflight skipped fails it, with or without a hold reason.
gate "every job but preflight skipped fails the fail-closed step" fail false skipped false success skipped
case ${OUT} in
*HELD*) fail "the fail-closed step says HELD: ${OUT}" ;;
*) pass "the fail-closed step never says HELD" ;;
esac
gate "a failed preflight fails the fail-closed step" fail false skipped false failure skipped
if awk '/^      - name: Fail closed on any non-success$/ { step = 1; next } step && /^        run: \|$/ { exit } step' "${CI}" |
	grep -q 'HOLD_REASON'; then
	fail "the fail-closed step still reads HOLD_REASON"
else
	pass "the fail-closed step reads no hold reason"
fi

# v1.70: CI Gate's held step, its if: and its run script.
want="if: \${{ github.event_name == 'pull_request' && needs.preflight.result == 'success' && needs.preflight.outputs.hold != '' }}"
got=$(awk '/^      - name: Report a held run \(v1\.70\)$/ { step = 1; next } step && /^        if:/ { sub(/^        /, ""); print; exit }' "${CI}")
if [ "${got}" = "${want}" ]; then
	pass "the held step runs only on a pull_request whose preflight succeeded with a hold reason"
else
	fail "the held step's if: is ${got}, want ${want}"
fi
got=$(awk '/^      - name: Fail closed on any non-success$/ { step = 1; next } step && /^        if:/ { sub(/^        /, ""); print; exit } step && /^        run:/ { exit }' "${CI}")
if [ "${got}" = "if: \${{ steps.held.outcome == 'skipped' }}   # v1.70" ]; then
	pass "the fail-closed step runs only when the held step skipped"
else
	fail "the fail-closed step's if: is ${got}"
fi
awk '
	/^      - name: Report a held run \(v1\.70\)$/ { step = 1; next }
	step && /^        run: \|$/ { run = 1; next }
	run && /^          / { print substr($0, 11); next }
	run && /^$/ { print ""; next }
	run { exit }
' "${CI}" > "${T}/held.sh"
[ -s "${T}/held.sh" ] || { echo "ci-tier-test: no held step run script in ${CI}"; exit 1; }
# held <name> <want: pass|fail> <CI_MERGE_QUEUE>
held() {
	local rc=0 out
	out=$(env -i PATH="${PATH}" HOLD_REASON="label needs-owner" MERGE_QUEUE="$3" bash -e "${T}/held.sh" 2>&1) || rc=$?
	local got=pass
	[ "${rc}" = 0 ] || got=fail
	case ${out} in
	*"HELD label needs-owner"*) ;;
	*) got="${got} (no HELD line)" ;;
	esac
	if [ "${got}" = "$2" ]; then pass "$1"; else fail "$1: held step ${got}, want $2: ${out}"; fi
}
held "under the merge queue a held PR run passes as HELD" pass true
held "with no merge queue a held PR run fails and names the hold" fail ""
held "CI_MERGE_QUEUE other than true fails a held PR run" fail false

# v1.67: CI Gate's if: under CI_MERGE_QUEUE.
# v1.73: a held draft under the merge queue skips CI Gate.
want="if: \${{ ((github.event_name == 'merge_group' || (startsWith(github.event_name, 'pull_request') && vars.CI_MERGE_QUEUE != 'true')) && always() || !cancelled()) && !(github.event_name == 'pull_request' && vars.CI_MERGE_QUEUE == 'true' && needs.preflight.result == 'success' && startsWith(needs.preflight.outputs.hold, 'draft')) }}"
got=$(awk '/^  ci-gate:$/ { job = 1; next } job && /^    if:/ { sub(/^    /, ""); print; exit }' "${CI}")
if [ "${got}" = "${want}" ]; then
	pass "CI Gate keeps always() on merge_group, and on a pull request only without CI_MERGE_QUEUE"
else
	fail "CI Gate's if: is ${got}, want ${want}"
fi

# v1.76: INTEGRATION_PATTERN, read from ci.yml, checked with preflight's grep.
pattern=$(sed -n "s/^  INTEGRATION_PATTERN: '\(.*\)'\$/\1/p" "${CI}")
if [ -z "${pattern}" ] || [ "${pattern}" = . ]; then
	fail "INTEGRATION_PATTERN is '${pattern}', want a pattern narrower than every file"
	pattern='^$'
else
	pass "INTEGRATION_PATTERN is set and narrower than every file"
fi
# paths <name> <want: hit|miss> <changed file>...
paths() {
	local name=$1 want=$2 got=miss
	shift 2
	if printf '%s\n' "$@" | grep -qE "${pattern}"; then got=hit; fi
	if [ "${got}" = "${want}" ]; then pass "${name}"; else fail "${name}: ${got}, want ${want}"; fi
}
paths "a docs-only PR misses the integration paths" miss docs/x.md README.md
paths "an app/src-only PR misses the integration paths" miss \
	app/src/main/kotlin/com/automatethethings/xkey/A.kt \
	app/src/test/kotlin/com/automatethethings/xkey/B.kt
paths "the compose file hits" hit docs/x.md build/docker/devcontainer/compose.yaml
paths "the Dockerfile hits" hit build/docker/devcontainer/Dockerfile
paths "the Makefile hits" hit README.md Makefile
paths "the workflow hits" hit .github/workflows/ci.yml
paths "a Gradle build file hits" hit app/build.gradle.kts
paths "one hit among app/src files hits" hit \
	app/src/main/kotlin/com/automatethethings/xkey/A.kt \
	gradle/libs.versions.toml \
	app/src/test/kotlin/com/automatethethings/xkey/B.kt
paths "a file merely named like an integration path misses" miss \
	docs/Makefile.md app/src/main/kotlin/build.gradle.kts.txt

[ "${fails}" = 0 ] || { echo "ci-tier-test: ${fails} failed"; exit 1; }
echo "ci-tier-test: all passed"
