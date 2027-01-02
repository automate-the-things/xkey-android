# SPDX-License-Identifier: AGPL-3.0-only
"""Behavioural tests of ci-template v1.72's merge_group proof, adapted: on
github.com a push to main skips its test jobs when a successful merge_group
run of this workflow on the same commit has a green CI Gate and Integration
job (every shard).

Usage: main-proof-tests.py [ci.yml [Makefile]]

Preflight's step `Main push proof (v1.72)` runs under bash with a fake curl
on PATH that answers by URL:

  P1   a green merge_group run on the commit: proof its id
  P2   the newest run whose CI Gate and Integration succeeded is taken
  P3   CI Gate not success: no proof
  P4   no Integration job in the run: no proof
  P5   an Integration job skipped: no proof
  P5a  one Integration shard failed, the others green: no proof
  P6   no merge_group run on the commit: no proof
  P7   the runs read fails (HTTP 500): warning, empty proof (full tier)
  P8   the jobs read fails: warning, empty proof (full tier)
  P9   no job credential: empty proof, no API call
  P10  a schedule, pull_request, merge_group or dispatch run, and a push to
       another branch, are never proven and make no call
  P10a a push to main off github.com is never proven and makes no call
  P11  a run listed with another head_sha or event is ignored

CI Gate's `Fail closed on any non-success` runs under bash with the needs
results filled in:

  G1   a proven push to main with every test job skipped passes
  G2   a push to main with no proof and the test jobs skipped fails
  G3   a proof on a run that is not a push to main excuses no skip
  G4   a proof excuses no failed job, and never a skipped preflight
  G5   the integration matrix with one shard failed (result failure) fails
       CI Gate, with or without a proof; every shard green passes

J1-J3 read the workflow: every test job skips on a proof, Soak keeps its
dispatch rule, and preflight outputs the step's proof.

M1-M4 read the Integration matrix: six shards named `Integration [shard
<n>]` (so the proof's `Integration` prefix reads every one), a compose project
per shard torn down by that shard, and `make it-jvm-test-shard`. With the
Makefile's path as the second argument, M5 runs `make -n it-jvm-test-shard
IT_SHARD=1` and wants TEST_SHARD=1 of TEST_SHARDS=6, the matrix's size, and M6
runs test-shard-union-tests.py with that count: the shards' union is the
whole JVM suite, no class in two shards and none lost.
"""
import json
import os
import re
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CI = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(HERE), "ci.yml")
failures = []
SHA = "a" * 40
TEST_JOBS = ("lint", "build", "unit-tests", "coverage", "lint-gates", "integration")


def check(cond, msg):
    if not cond:
        failures.append(msg)
        print(f"FAIL: {msg}")
    else:
        print(f"PASS: {msg}")


def step_script(text, name):
    m = re.search(r"\n      - name: " + re.escape(name) + r"\n(?:        [^\n]*\n)*?        run: \|\n((?:          [^\n]*\n|\n)*)", text)
    if not m:
        return None
    return "\n".join(line[10:] for line in m.group(1).splitlines())


def job_block(text, job):
    m = re.search(r"\n  " + re.escape(job) + r":\n((?:    [^\n]*\n|\n)*)", text)
    return m.group(1) if m else ""


def job_if(text, job):
    m = re.search(r"^    if: \$\{\{ (.*) \}\}", job_block(text, job), re.M)
    return m.group(1) if m else None


# Answers by URL: the runs list from $FAKE_DIR/runs, a run's jobs from
# $FAKE_DIR/jobs.<id>. A file's first line is the HTTP code. Every URL is
# logged to $FAKE_DIR/urls.
FAKE_CURL = r"""#!/bin/bash
out= url=
while [ $# -gt 0 ]; do
  case "$1" in -o) out=$2; shift 2;; -H|-w|--max-time) shift 2;; -*) shift;; *) url=$1; shift;; esac
done
echo "$url" >> "$FAKE_DIR/urls"
case "$url" in
  */actions/workflows/ci.yml/runs\?*) f="$FAKE_DIR/runs";;
  */actions/runs/*/jobs\?*) id=${url%/jobs\?*}; id=${id##*/}; f="$FAKE_DIR/jobs.$id";;
  *) f=/nonexistent;;
esac
if [ ! -f "$f" ]; then printf 404; exit 0; fi
head -1 "$f" | tr -d '\n'; tail -n +2 "$f" > "${out:-/dev/null}"
"""


def run(script, runs=None, jobs=None, event="push", ref="refs/heads/main",
        server="https://github.com", cred="placeholder"):
    """runs: (code, list of run dicts); jobs: {id: (code, list of (name, conclusion))}."""
    with tempfile.TemporaryDirectory() as d:
        bindir = os.path.join(d, "bin")
        os.mkdir(bindir)
        p = os.path.join(bindir, "curl")
        with open(p, "w") as f:
            f.write(FAKE_CURL)
        os.chmod(p, stat.S_IRWXU)
        if runs is not None:
            with open(os.path.join(d, "runs"), "w") as f:
                f.write(f"{runs[0]}\n{json.dumps({'total_count': len(runs[1]), 'workflow_runs': runs[1]})}\n")
        for i, (code, js) in (jobs or {}).items():
            with open(os.path.join(d, f"jobs.{i}"), "w") as f:
                f.write(f"{code}\n{json.dumps({'jobs': [{'name': n, 'conclusion': c} for n, c in js]})}\n")
        out = os.path.join(d, "output")
        open(out, "w").close()
        env = {"PATH": bindir + ":" + os.environ.get("PATH", "/usr/bin:/bin"),
               "FAKE_DIR": d, "RUNNER_TEMP": d, "GITHUB_OUTPUT": out,
               "EVENT": event, "SERVER": server, "REF": ref, "SHA": SHA,
               "GH_RUNS_API": "https://api.github.com/repos/o/r/actions/workflows/ci.yml/runs",
               "GH_REPO_API": "https://api.github.com/repos/o/r",
               "JOB_TOKEN": cred}
        r = subprocess.run(["bash", "-e", "-c", script], env=env, capture_output=True, text=True)
        o = open(out).read()
        urls = open(os.path.join(d, "urls")).read().split() if os.path.exists(os.path.join(d, "urls")) else []
    pr = re.search(r"^proof=(.*)$", o, re.M)
    proof = pr.group(1) if pr else None
    return proof, r.returncode, r.stdout + r.stderr, urls


def mg(i, sha=SHA, event="merge_group"):
    return {"id": i, "event": event, "head_sha": sha, "conclusion": "success", "status": "completed"}


INTEG = ["Integration [shard 0]", "Integration [shard 1]", "Integration [shard 2]"]
GREEN = ([("Preflight [changed files, architecture gates]", "success")]
         + [(n, "success") for n in INTEG] + [("CI Gate", "success")])


def gate(script, checks, results, proof="", push_main="true"):
    """checks: [(job, class)]; results: {job: result}, every other job success."""
    s = re.sub(r"\$\{\{ needs\.([a-z-]+)\.result \}\}", lambda m: results.get(m.group(1), "success"), script)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "DOCS_ONLY": "false",
           "DISPATCH": "false", "FULL_TIER": "true", "INTEGRATION_SEL": "true",
           "DRAFT": "false", "PROOF": proof, "PUSH_MAIN": push_main}
    r = subprocess.run(["bash", "-e", "-c", s], env=env, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def main():
    text = open(CI).read()
    guard = step_script(text, "Main push proof (v1.72)")
    check(guard is not None and "${{" not in guard, "P0 the proof step is found and its script reads only env")
    if guard is None:
        sys.exit(1)
    check("GH_RUNS_API: ${{ github.api_url }}/repos/${{ github.repository }}/actions/workflows/ci.yml/runs" in text,
          "P0a the step reads github.com's runs API from github.api_url")

    p, rc, out, urls = run(guard, runs=(200, [mg(7)]), jobs={7: (200, GREEN)})
    check(p == "7" and rc == 0, f"P1 a green merge_group run proves the push: {p!r} rc={rc} {out[-300:]}")
    check(any("event=merge_group" in u and f"head_sha={SHA}" in u and "status=success" in u for u in urls),
          f"P1a the runs read filters event, head_sha and status: {urls}")

    p, rc, out, _ = run(guard, runs=(200, [mg(5), mg(9), mg(8)]),
                        jobs={9: (200, [("CI Gate", "failure")] + [(n, "success") for n in INTEG]),
                              8: (200, GREEN), 5: (200, GREEN)})
    check(p == "8", f"P2 the newest run with a green gate and full tier is taken: {p!r}")

    p, rc, out, _ = run(guard, runs=(200, [mg(7)]),
                        jobs={7: (200, [("CI Gate", "failure")] + [(n, "success") for n in INTEG])})
    check(p == "", f"P3 CI Gate not success: no proof: {p!r}")

    p, rc, out, _ = run(guard, runs=(200, [mg(7)]), jobs={7: (200, [("CI Gate", "success")])})
    check(p == "", f"P4 no Integration job: no proof: {p!r}")

    p, rc, out, _ = run(guard, runs=(200, [mg(7)]),
                        jobs={7: (200, [("CI Gate", "success")] + [(n, "skipped") for n in INTEG])})
    check(p == "", f"P5 a skipped Integration job: no proof: {p!r}")

    p, rc, out, _ = run(guard, runs=(200, [mg(7)]),
                        jobs={7: (200, [("CI Gate", "success"), (INTEG[0], "success"),
                                        (INTEG[1], "failure"), (INTEG[2], "success")])})
    check(p == "", f"P5a one Integration shard failed: no proof: {p!r}")

    p, rc, out, _ = run(guard, runs=(200, []))
    check(p == "" and "no successful merge_group run" in out, f"P6 no merge_group run: {p!r}")

    p, rc, out, _ = run(guard, runs=(500, []))
    check(p == "" and rc == 0 and "could not be read" in out, f"P7 a failed runs read runs the full tier: {p!r} rc={rc}")

    p, rc, out, _ = run(guard, runs=(200, [mg(7)]), jobs={7: (502, [])})
    check(p == "" and rc == 0 and "could not be read" in out, f"P8 a failed jobs read runs the full tier: {p!r} rc={rc}")

    p, rc, out, urls = run(guard, runs=(200, [mg(7)]), jobs={7: (200, GREEN)}, cred="")
    check(p == "" and urls == [], f"P9 no job credential: full tier, no call: {p!r} {urls}")

    for ev, ref in (("schedule", "refs/heads/main"), ("pull_request", "refs/pull/1/merge"),
                    ("merge_group", "refs/heads/gh-readonly-queue/main/pr-1-x"),
                    ("workflow_dispatch", "refs/heads/main"), ("push", "refs/heads/other")):
        p, rc, out, urls = run(guard, runs=(200, [mg(7)]), jobs={7: (200, GREEN)}, event=ev, ref=ref)
        check(p == "" and rc == 0 and urls == [], f"P10 a {ev} run on {ref} is never proven: {p!r} {urls}")

    p, rc, out, urls = run(guard, runs=(200, [mg(7)]), jobs={7: (200, GREEN)}, server="https://forge.example.com")
    check(p == "" and urls == [], f"P10a a push to main off github.com is never proven: {p!r} {urls}")

    p, rc, out, _ = run(guard, runs=(200, [mg(7, sha="b" * 40), mg(6, event="pull_request")]),
                        jobs={7: (200, GREEN), 6: (200, GREEN)})
    check(p == "", f"P11 a listed run on another commit or event is ignored: {p!r}")

    # CI Gate.
    gs = step_script(text, "Fail closed on any non-success")
    checks = re.findall(r'^          check (\S+)\s+"\$\{\{ needs\.\1\.result \}\}" (\w+)', text, re.M)
    check(gs is not None and len(checks) >= 7, f"G0 CI Gate's fail-closed script and check lines are found: {checks}")
    if gs is None:
        sys.exit(1)
    skips = {j: "skipped" for j, c in checks if j != "preflight"}
    rc, out = gate(gs, checks, skips, proof="7")
    check(rc == 0 and "SKIP lint (commit proven by merge_group run 7)" in out,
          f"G1 a proven push to main with every test job skipped passes: rc={rc} {out[-400:]}")
    rc, out = gate(gs, checks, skips)
    check(rc != 0, f"G2 no proof: the skipped test jobs fail CI Gate: rc={rc}")
    rc, out = gate(gs, checks, skips, proof="7", push_main="false")
    check(rc != 0, f"G3 a proof off a push to main excuses no skip: rc={rc}")
    rc, out = gate(gs, checks, dict(skips, integration="failure"), proof="7")
    check(rc != 0, f"G4 a proof excuses no failed job: rc={rc}")
    rc, out = gate(gs, checks, dict(skips, preflight="skipped"), proof="7")
    check(rc != 0, f"G4a a proof never excuses a skipped preflight: rc={rc}")
    rc, out = gate(gs, checks, {"soak": "skipped", "integration": "failure"})
    check(rc != 0 and "FAIL integration (failure)" in out,
          f"G5 the integration matrix with one shard failed fails CI Gate: rc={rc}")
    rc, out = gate(gs, checks, {"soak": "skipped", "integration": "failure"}, proof="7")
    check(rc != 0, f"G5a ... and a proof does not change that: rc={rc}")
    rc, out = gate(gs, checks, {"soak": "skipped"})
    check(rc == 0, f"G5b every shard green passes CI Gate: rc={rc} {out[-300:]}")

    # The workflow.
    for j in TEST_JOBS:
        cond = job_if(text, j)
        check(cond is not None and "needs.preflight.outputs.proof == ''" in cond,
              f"J1 {j} skips on a proven push to main: {cond}")
    check("proof" not in (job_if(text, "soak") or ""), "J2 Soak keeps its dispatch-only rule")
    check("      proof: ${{ steps.guard.outputs.proof }}\n" in job_block(text, "preflight"),
          "J3 preflight outputs the proof step's proof")
    check("PROOF: ${{ needs.preflight.outputs.proof }}" in text
          and "PUSH_MAIN: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}" in text,
          "J3a CI Gate reads the proof and whether the run is a push to main")
    check(re.search(r"^  image:\n", text, re.M) is None and "needs.image" not in text
          and "Devcontainer image" not in text.replace("no Devcontainer image job", ""),
          "J4 no Devcontainer image job, and nothing reads one")
    gn = re.search(r"^    needs: \[([^\]]*)\]\n", job_block(text, "ci-gate") or "", re.M)
    check(gn is not None and sorted(gn.group(1).split(", ")) == sorted(j for j, _ in checks),
          f"J5 CI Gate's needs list and its check lines name the same jobs: {gn and gn.group(1)} {checks}")

    # The Integration matrix.
    integ = job_block(text, "integration")
    check("\n    name: Integration [shard ${{ matrix.shard }}]\n" in "\n" + integ,
          "M1 every Integration shard's name starts `Integration`, so the proof reads each one")
    sh = re.search(r"^      matrix:\n        shard: \[([0-9, ]*)\]", integ, re.M)
    shards = [int(x) for x in sh.group(1).split(",")] if sh else []
    check(shards == [0, 1, 2, 3, 4, 5], f"M2 the integration matrix is shards 0, 1, 2, 3, 4, 5: {shards}")
    check("IT_SHARD: ${{ matrix.shard }}" in integ
          and re.search(r"^      IT_PROJECT: [^\n]*-\$\{\{ matrix\.shard \}\}$", integ, re.M) is not None,
          "M3 each shard's compose project carries its shard number")
    check('run: make it-jvm-test-shard IT_SHARD="$IT_SHARD" IT_PROJECT="$IT_PROJECT" IT_IMAGE="$IT_IMAGE"' in integ
          and '-p "$IT_PROJECT" down --volumes' in integ,
          "M4 each shard runs make it-jvm-test-shard and tears its own stack down")
    if len(sys.argv) > 2:
        mk = os.path.abspath(sys.argv[2])
        r = subprocess.run(["make", "-n", "-f", mk, "it-jvm-test-shard", "IT_SHARD=1", "IT_IMAGE=sha256:0"],
                           cwd=os.path.dirname(mk), capture_output=True, text=True)
        check(r.returncode == 0 and f"make test-shard TEST_SHARD=1 TEST_SHARDS={len(shards)}" in r.stdout
              and len(shards) == 6,
              f"M5 make -n it-jvm-test-shard IT_SHARD=1 runs shard 1 of TEST_SHARDS=6: {r.stdout[-200:]} {r.stderr[-200:]}")
        u = subprocess.run([sys.executable, "-I", os.path.join(HERE, "test-shard-union-tests.py"),
                            "--shards", str(len(shards)), "--root", os.path.dirname(mk)],
                           capture_output=True, text=True)
        check(u.returncode == 0 and len(shards) > 0,
              f"M6 the {len(shards)} shards' union is the whole JVM suite (test-shard-union-tests.py): "
              f"{u.stdout[-300:]} {u.stderr[-200:]}")

    print(f"\n{len(failures)} failure(s)")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
