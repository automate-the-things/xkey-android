# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for ci-template v1.64 and later (owner direction 12-01): the merge queue and
GitHub-hosted runners by default. ci.yml takes the merge_group trigger; a
queue run is the full pull request gate set, CI Gate reports on the queue
ref under always(), each queue entry has its own concurrency group (no
ejection by a later entry), and every job runs hosted unless the repository
sets CI_RUNNER_POOL=balanced:

v1.67 (the Tenant Agent's order 2026-12-01 18:17Z): a pull_request run is the
fast tier and the merge_group run the full tier (M15-M17), a pull_request run
is held by preflight (M18-M20), and automerge re-runs a held run when a hold
label comes off (M22). automerge v13.6 also restarts a held run on its CI run's
completion, each such run in its own concurrency group (M22c), and v13.7
re-runs only the newest CI run on the head (M22d, v13.8 and later too), with no schedule and no
job that merges (M23). v1.70: CI Gate reports a held run in its own step,
which hold-tests.py runs; the fail-closed step has no held branch (M20b).

  python3 -I software/templates/github-actions/testdata/merge-queue-tests.py
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CI = os.path.join(os.path.dirname(HERE), "ci.yml")
AUTOMERGE = os.path.join(os.path.dirname(HERE), "automerge.yml")
failures = []
# v1.90.0: the exact text before a light job's hosted runner.
LIGHT = ("github.server_url == 'https://github.com' && vars.CI_RUNNER_POOL == 'balanced' && "
         "(github.event_name == 'merge_group' || github.event_name == 'push' && github.ref == 'refs/heads/main' || "
         "github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository) && "
         "contains(fromJSON('[\"light\",\"bigdisk\",\"bigdisk-docker\"]'), vars.CI_LIGHT_RUNNER) && "
         "fromJSON(format('[\"self-hosted\",\"linux\",\"x64\",\"{0}\",\"pr-tier\"]', vars.CI_LIGHT_RUNNER)) || ")
QREF ="refs/heads/gh-readonly-queue/main/pr-{n}-{sha}"


def check(cond, msg):
    print(f"{'PASS' if cond else 'FAIL'}: {msg}")
    if not cond:
        failures.append(msg)


def evaluate(expr, ctx):
    """&& / || select a value as Python's and / or do; == compares."""
    py = re.sub(r"contains\(github\.event\.pull_request\.labels\.\*\.name, '([^']*)'\)",
                lambda m: repr(m.group(1) in ctx.get("labels", ())), expr)
    # This repository's main group is format('main-{0}-{1}', github.event_name,
    # github.sha), so format() takes one or more github.* arguments here.
    def fmt(m):
        s = m.group(1)
        for i, k in enumerate(re.findall(r"github\.([a-z_]+)", m.group(2))):
            s = s.replace("{%d}" % i, ctx[k])
        return repr(s)
    py = re.sub(r"format\('([^']*)'((?:, github\.[a-z_]+)+)\)", fmt, py)
    py = re.sub(r"startsWith\(github\.([a-z_]+), '([^']*)'\)",
                lambda m: repr(ctx[m.group(1)].startswith(m.group(2))), py)
    py = re.sub(r"(github|vars)\.([A-Za-z_]+) (==|!=) '([^']*)'",
                lambda m: repr((ctx.get(m.group(2), "") == m.group(4)) == (m.group(3) == "==")), py)
    py = re.sub(r"(github|vars)\.([A-Za-z_]+)", lambda m: repr(ctx.get(m.group(2), "")), py)
    py = py.replace("&&", " and ").replace("||", " or ").replace("!", " not ")
    return eval(py, {"__builtins__": {}})


def runner_of(expr, ctx):
    """A light job's runs-on for one context: the two functions the light
    runner text calls and the head repository's name first, then evaluate()."""
    value = ctx["CI_LIGHT_RUNNER"]
    expr = expr.replace("github.event.pull_request.head.repo.full_name", "github.head_repo")
    expr = re.sub(r"contains\(fromJSON\('([^']*)'\), vars\.CI_LIGHT_RUNNER\)",
                  lambda m: repr(value in json.loads(m.group(1))), expr)
    expr = re.sub(r"fromJSON\(format\('([^']*)', vars\.CI_LIGHT_RUNNER\)\)",
                  lambda m: repr(json.loads(m.group(1).replace("{0}", value))), expr)
    expr = re.sub(r"fromJSON\('([^']*)'\)", lambda m: repr(json.loads(m.group(1))), expr)
    return evaluate(expr, ctx)


def main():
    text = open(CI).read()
    hv = re.match(r"# ci-template: v1\.(\d+)(?:\.\d+)? ", text)
    check(hv is not None and int(hv.group(1)) >= 64, "M0 the header names v1.64 or later")

    on = re.search(r"\non:\n(.*?)\n(?=\S)", text, re.S)
    check(on is not None and "\n  merge_group:\n    types: [checks_requested]" in on.group(1),
          "M1 on: takes merge_group, types [checks_requested]")
    check(on is not None and not re.search(r"\n  merge_group:\n    types: \[checks_requested\]\n    branches", on.group(1)),
          "M2 merge_group carries no branch filter (the ruleset scopes the queue)")

    m = re.search(r"\nconcurrency:\n  group: \$\{\{ github\.workflow \}\}-\$\{\{ (.*) \}\}\n", text)
    check(m is not None, "M3 the concurrency group is found")
    if m:
        g = lambda **kw: evaluate(m.group(1), dict({"repository": "o/r", "sha": "s"}, **kw))
        a = g(event_name="merge_group", ref=QREF.format(n=1, sha="a" * 40), sha="q1")
        b = g(event_name="merge_group", ref=QREF.format(n=2, sha="b" * 40), sha="q2")
        pr = g(event_name="pull_request", ref="refs/pull/1/merge")
        main = g(event_name="push", ref="refs/heads/main", sha="m1")
        check(a == QREF.format(n=1, sha="a" * 40), f"M4 a queue run groups by its queue ref, got {a!r}")
        check(len({a, b, pr, main}) == 4, "M5 two queue entries, the PR and main share no group: no ejection")

    tier = re.search(r"\n  CI_FULL_TIER: \$\{\{ (.*) \}\}\n", text)
    check(tier is not None and evaluate(tier.group(1), {"event_name": "merge_group", "ref": QREF.format(n=1, sha="a" * 40)}) is True,
          "M6 CI_FULL_TIER is true on merge_group: the full gate set")

    pre = re.search(r"\n  preflight:\n(.*?)\n  [a-z]", text, re.S)
    # v1.65: ubuntu-latest unless CI_RUNNER_POOL is balanced; balanced, the v1.63
    # expression, which names no merge_group, so a queue run stays hosted
    # (runner-labels-tests.py part L evaluates it event by event). v1.66: the
    # same, with ubuntu-latest for a push to main with the main-only labels set,
    # and (owner item 393 a) merge_group named once, beside the same-repository
    # pull request, so a balanced queue run is placed as that pull request is.
    # v1.76: preflight runs on ubuntu-latest on every event; the balanced
    # placement and CI_PREFLIGHT_RUNS_ON are withdrawn from it.
    ro = pre and re.findall(r"\n    runs-on: (.*)\n", pre.group(1))
    # v1.90.0: a light job's self-hosted unit comes first, under balanced with
    # CI_LIGHT_RUNNER set; else hosted.
    want = "${{ " + LIGHT + "'ubuntu-latest' }}   # v1.90.0: a light job"
    check(ro == [want],
          f"M7 preflight runs on ubuntu-latest on every event unless balanced and CI_LIGHT_RUNNER name a light unit: {ro}")
    # L8 and L9 of the template's runner-labels-tests.py: with CI_LIGHT_RUNNER
    # unset, preflight, gitleaks and queue-sweep are hosted on every event,
    # merge_group included, whatever CI_QUEUE_RUNNER_LABEL and CI_RUNNER_POOL
    # hold. Set to one of its three values under balanced, they take the own
    # unit on a push to main, a merge_group run and a same-repository pull
    # request alone; a fork stays hosted. An expression is evaluated, not
    # trusted.
    runs = [("merge_group", QREF.format(n=1, sha="0" * 40), "", True),
            ("pull_request", "refs/pull/1/merge", "o/r", True),
            ("pull_request", "refs/pull/1/merge", "fork/r", False),
            ("pull_request", "refs/pull/1/merge", "", False),   # a deleted fork
            ("pull_request_target", "refs/heads/main", "o/r", False),
            ("push", "refs/heads/main", "", True),
            ("push", "refs/heads/topic", "", False),
            ("push", "refs/tags/v1", "", False),
            ("schedule", "refs/heads/main", "", False),
            ("workflow_dispatch", "refs/heads/main", "", False)]
    labels = ("light", "bigdisk", "bigdisk-docker")
    bad, read = [], 0
    for name in ("preflight", "gitleaks", "queue-sweep"):
        job = re.search(r"\n  " + name + r":\n((?:    .*\n|\s*\n|  #.*\n)*)", text)
        lines = re.findall(r"^    runs-on: (.*?)(?: +#.*)?$", job.group(1), re.M) if job else []
        if len(lines) != 1:
            bad.append(f"{name}: {lines}")
            continue
        read += 1
        # v1.89.1: the line does not read the queue label at all.
        if "CI_QUEUE_RUNNER_LABEL" in lines[0]:
            bad.append(f"{name} reads CI_QUEUE_RUNNER_LABEL")
        expr = re.fullmatch(r"\$\{\{ (.*) \}\}", lines[0])
        expr = expr.group(1) if expr else repr(lines[0])
        for queue in ("", "merge-queue", "other-label"):
            for pool in ("", "hosted", "self-hosted", "balanced"):
                for light in ("",) + labels + ("gpu", "ubuntu-latest", 'light","gpu'):
                    for event, ref, head, own in runs:
                        got = runner_of(expr, {"event_name": event, "ref": ref, "head_repo": head, "repository": "o/r",
                                               "server_url": "https://github.com", "CI_QUEUE_RUNNER_LABEL": queue,
                                               "CI_RUNNER_POOL": pool, "CI_LIGHT_RUNNER": light})
                        unit = own and pool == "balanced" and light in labels
                        if got != (["self-hosted", "linux", "x64", light, "pr-tier"] if unit else "ubuntu-latest"):
                            bad.append(f"{name}, queue {queue!r}, pool {pool!r}, light {light!r}, {event} {ref} {head}: {got}")
    check(read == 3 and not bad,
          "L8 preflight, gitleaks and queue-sweep are hosted on every event with CI_LIGHT_RUNNER unset and for a fork "
          f"with it set, take the own unit under balanced alone, and do not read the queue label (v1.89.1, v1.90.0): {bad[:6]}")
    code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    check(code.count("vars.CI_PREFLIGHT_RUNS_ON") == 0,
          "M8 CI_PREFLIGHT_RUNS_ON is read nowhere (v1.76)")

    gate = re.search(r"\n  ci-gate:\n(?:.*\n)*?    if: \$\{\{ (.*) \}\}\n", text)
    check(gate is not None, "M9 the ci-gate if: is found")
    if gate:
        expr = gate.group(1).replace("needs.preflight.outputs.verdict", "github.verdict")
        for ev in ("merge_group", "pull_request"):
            for cancelled in (False, True):
                e = expr.replace("always()", "True").replace("cancelled()", repr(cancelled))
                got = evaluate(e, {"event_name": ev, "verdict": "run"})
                check(bool(got), f"M10 CI Gate runs on {ev}, cancelled={cancelled}, so it never reads as a skip")
        e = expr.replace("always()", "True").replace("cancelled()", "True")
        check(not evaluate(e, {"event_name": "push", "verdict": "run"}), "M11 a cancelled push run keeps !cancelled()")

    # v1.86.1 (owner order 12-11): CI_RUNNER_POOL is hosted, self-hosted or
    # balanced; any other value fails preflight; hosted emits hosted and exits.
    val = re.search(r'case "\$\{POOL:-\}" in\n *hosted \| self-hosted \| balanced\) ;;\n *\*\)\n(.*?);;\n *esac\n', text, re.S)
    check(val is not None and "::error::" in val.group(1) and "exit 1" in val.group(1),
          "M12a the selection fails on a CI_RUNNER_POOL that is not hosted, self-hosted or balanced")
    sel = re.search(r'if \[ "\$POOL" = hosted \]; then\n(.*?)\n *fi\n', text, re.S)
    check(sel is not None and 'emit "$HOSTED" "$HOSTED"' in sel.group(1) and "exit 0" in sel.group(1),
          "M12 the selection emits hosted and exits when CI_RUNNER_POOL is hosted")
    check("POOL: ${{ vars.CI_RUNNER_POOL }}" in text, "M13 the selection reads vars.CI_RUNNER_POOL")
    i_pool, i_fork = text.find('"$POOL" = hosted'), text.find("v1.52", text.find('"$POOL" = hosted'))
    check(0 < i_pool < i_fork, "M14 the hosted default comes before the v1.52 fork case")

    # v1.67: the tier split.
    if tier:
        t = lambda **kw: evaluate(tier.group(1), kw)
        check(t(event_name="pull_request", ref="refs/pull/1/merge") is False,
              "M15 CI_FULL_TIER is false on a pull_request: the fast tier")
        check(t(event_name="pull_request", ref="refs/pull/1/merge", labels=("ci:full",)) is True,
              "M16 CI_FULL_TIER is true on a pull_request labelled ci:full")
        full = [t(event_name="merge_group", ref=QREF.format(n=1, sha="a" * 40)),
                t(event_name="push", ref="refs/heads/main"), t(event_name="schedule", ref="refs/heads/main"),
                t(event_name="workflow_dispatch", ref="refs/heads/main")]
        # This repository keeps its dispatch rule: a dispatch on any branch is the
        # full tier, so a docs-only PR can be validated in full by a dispatch.
        check(all(x is True for x in full) and t(event_name="workflow_dispatch", ref="refs/heads/x") is True,
              "M17 CI_FULL_TIER is true on merge_group, a push to main, a schedule run and a dispatch on any branch")
    integ = re.search(r"\n  integration:\n(?:.*\n)*?    if: \$\{\{ (.*) \}\}\n", text)
    check(tier is not None and integ is not None and integ.group(1).startswith(tier.group(1) + " && "),
          "M15a the integration job's if: begins with CI_FULL_TIER's expression")
    check('check integration "${{ needs.integration.result }}" full' in text, "M15b CI Gate reads integration as full")
    # v1.67: held runs.
    check(pre is not None and not re.search(r"\n    if: ", pre.group(1).split("    steps:\n")[0]),
          "M18 preflight has no job-level if:, so a draft reaches the hold step")
    steps = re.findall(r"\n      - (?:name: ([^\n]*)|uses: [^\n]*)\n((?:        [^\n]*\n)*)", pre.group(1) + "\n") if pre else []
    check(bool(steps) and steps[0][0] == "Hold a pull request run (v1.67)"
          and "        if: ${{ github.event_name == 'pull_request' }}\n" in steps[0][1],
          "M19 preflight's first step is the hold step, on pull_request only")
    # This ci.yml has no schedule guard, so no `verdict`: the hold step's reason
    # is what every later preflight step and every other job reads.
    later = steps[1:]
    check(len(later) >= 4 and all("if: ${{ steps.hold.outputs.reason == '' }}" in s[1] for s in later),
          "M20 every preflight step after the hold step skips on a held run")
    check(pre is not None and "      hold: ${{ steps.hold.outputs.reason }}\n" in pre.group(1)
          and all(re.search(r"\n  " + j + r":\n(?:    .*\n)*?    if: \$\{\{ .*needs\.preflight\.outputs\.hold == ''", text)
                  for j in ("lint-gates", "integration")),
          "M20a preflight outputs the hold reason and every job that builds skips on a held run")
    gs = re.search(r"\n      - name: Fail closed on any non-success\n(.*?)\n          exit \$BAD\n", text, re.S)
    hs = re.search(r"\n      - name: Report a held run \(v1\.70\)\n(?:        [^\n]*\n)*?        if: \$\{\{ (.*) \}\}\n", text)
    check(gs is not None and hs is not None
          and hs.group(1) == "github.event_name == 'pull_request' && needs.preflight.result == 'success' && needs.preflight.outputs.hold != ''"
          and gs.group(1).startswith("        if: ${{ steps.held.outcome == 'skipped' }}")
          and "HOLD_REASON" not in gs.group(1),
          "M20b v1.70: CI Gate's held step runs only on a pull_request whose preflight succeeded with a hold reason; the fail-closed step runs when it skipped")
    am = open(AUTOMERGE).read()
    # M21 (v13.4's update_branch under CI_MERGE_QUEUE) went with the merge job in v13.7.
    rj = re.search(r"\n  restart-held:\n(.*)", am, re.S)
    check(rj is not None and "github.server_url == 'https://github.com'" in rj.group(1)
          and "github.event.action == 'unlabeled'" in rj.group(1)
          and "github.event.label.name == 'needs-owner'\n" in rj.group(1)
          and "actions/runs/$id/rerun" in rj.group(1),
          "M22 automerge re-runs a held run when needs-owner is removed, on github.com only")
    check(rj is not None and "needs-coordinator" not in rj.group(1) and "do-not-finish" not in rj.group(1),
          "M22a v13.5: no abolished label restarts a held run")
    check(rj is not None and "github.event_name == 'workflow_run' && github.event.workflow_run.name == 'CI'" in rj.group(1)
          and "github.event.workflow_run.event == 'pull_request'" in rj.group(1)
          and "format('ci-run-{0}', github.event.workflow_run.id)" in am,
          "M22c v13.6: a completed pull_request CI run reaches the restart, in a concurrency group of its own")
    check(re.match(r"# automerge v13\.(?:[7-9]|[1-9][0-9])\b", am) is not None and rj is not None
          and "HEAD_BRANCH: ${{ github.event.workflow_run.head_branch }}" in rj.group(1)
          and rj.group(1).index('newest=$(latest)') < rj.group(1).index("actions/runs/$id/rerun"),
          "M22d v13.7 and later (v13.8): the restart lists the head's CI runs before any re-run and reads the run's branch through env")
    # M23 v13.7: event-only, one job, and nothing in it merges.
    on = re.search(r"\non:\n((?:  [^\n]*\n|\s*\n)*)", am)
    triggers = re.findall(r"^  ([a-z_]+):", on.group(1), re.M) if on else None
    check(triggers == ["pull_request_target", "workflow_run"],
          f"M23 automerge's triggers are pull_request_target and workflow_run only: {triggers}")
    check(not re.search(r"^\s*(schedule|cron)\s*:", am, re.M) and "'*/" not in am,
          "M23a automerge has no schedule trigger and no cron")
    jobs_block = am[am.index("\njobs:\n"):] if "\njobs:\n" in am else ""
    job_ids = re.findall(r"^  ([a-z][a-z0-9_-]*):\s*$", jobs_block, re.M)
    check(job_ids == ["restart-held"], f"M23b automerge has one job, restart-held: {job_ids}")
    merges = [m for m in (r"/merge\b", r"\bgh pr merge\b", r"enablePullRequestAutoMerge", r"\bgit (?:push|merge)\b",
                          r"/update\?style=", r"secrets\.", r"contents: write", r"pull-requests: write")
              if re.search(m, am)]
    check(not merges, f"M23c no job in automerge merges, pushes, arms auto-merge, writes contents or PRs, or reads a secret: {merges}")
    hl = re.findall(r"\n          HOLD_LABELS: '([^']*)'", text)
    check(hl == ["needs-owner"], f"M22b v1.69: the hold step's HOLD_LABELS is needs-owner only: {hl}")

    print(f"{'ALL PASS' if not failures else f'{len(failures)} FAILED'}")
    sys.exit(1 if failures else 0)


main()
