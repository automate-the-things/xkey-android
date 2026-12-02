#!/usr/bin/env bash
# Tests ci.yml's tiers (ci-template v1.67): integration is the full tier, so a
# pull request runs it only when labelled ci:full, and never a docs-only,
# draft or held one; CI Gate, its run script read from the workflow itself,
# passes a skipped integration only when the full tier is not selected, and
# passes a held pull request run as HELD only when preflight succeeded.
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
want="if: \${{ ${tier} && !github.event.pull_request.draft && needs.preflight.outputs.hold == '' && needs.preflight.outputs.docs_only != 'true' }}"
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
#      [hold reason] [pull: true|false] [preflight result] [other jobs' result]
gate() {
	sed -e "s/\${{ needs\.integration\.result }}/$4/" \
		-e "s/\${{ needs\.preflight\.result }}/${8:-success}/" \
		-e 's/\${{ needs\.soak\.result }}/skipped/' \
		-e "s/\${{ needs\.[a-z-]*\.result }}/${9:-success}/g" "${T}/gate.tmpl" > "${T}/gate.sh"
	local rc=0 out
	out=$(env -i PATH="${PATH}" DOCS_ONLY="$3" FULL_TIER="${5:-true}" HOLD_REASON="${6:-}" PULL="${7:-true}" \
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
# v1.67: a held pull request run passes as HELD; nothing else does.
gate "a held PR run passes as HELD" pass false skipped false "label do-not-finish" true success skipped
case ${OUT} in
*"HELD label do-not-finish"*) pass "a held PR run's gate names the hold" ;;
*) fail "a held PR run's gate does not say HELD: ${OUT}" ;;
esac
gate "a held reason off pull_request fails" fail false skipped true "label do-not-finish" false success skipped
gate "a held reason with a failed preflight fails" fail false skipped false "draft" true failure skipped

# v1.67: CI Gate's if: under CI_MERGE_QUEUE.
want="if: \${{ (github.event_name == 'merge_group' || (startsWith(github.event_name, 'pull_request') && vars.CI_MERGE_QUEUE != 'true')) && always() || !cancelled() }}"
got=$(awk '/^  ci-gate:$/ { job = 1; next } job && /^    if:/ { sub(/^    /, ""); print; exit }' "${CI}")
if [ "${got}" = "${want}" ]; then
	pass "CI Gate keeps always() on merge_group, and on a pull request only without CI_MERGE_QUEUE"
else
	fail "CI Gate's if: is ${got}, want ${want}"
fi

[ "${fails}" = 0 ] || { echo "ci-tier-test: ${fails} failed"; exit 1; }
echo "ci-tier-test: all passed"
