# SPDX-License-Identifier: AGPL-3.0-only
"""Tests of the documentation-only push to main (ci-template v1.87.0): it
runs only the docs checks, and any doubt runs everything.

  D  the diff step of ci.yml, under bash in real git repositories
  G  the CI Gate step on such a push, and without one
  I  the job and step conditions of ci.yml
  P  the push filters of signatures, codeql and toolchain-image against
     DOCS_ONLY_PATTERN

The template skips its lint-gates job on such a push. Here that job holds
the releasability check, so it runs, without the toolchain image.

  python3 -I scripts/testdata/ci-docs-push-tests.py
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
WORKFLOWS = os.path.join(os.path.dirname(os.path.dirname(HERE)), ".github", "workflows")
failures = []


def read(name):
    with open(os.path.join(WORKFLOWS, name)) as f:
        return f.read()


def check(cond, msg):
    print(("PASS: " if cond else "FAIL: ") + msg)
    if not cond:
        failures.append(msg)


def step(text, name):
    m = re.search(r"\n      - name: " + re.escape(name) + r"\n((?:        [^\n]*\n)*?)        run: \|\n((?:          [^\n]*\n|\n)*)", text)
    return m.group(1), "\n".join(line[10:] for line in m.group(2).splitlines())


CI = read("ci.yml")
PATTERN = re.search(r"^  DOCS_ONLY_PATTERN: '(.*)'$", CI, re.M).group(1)
HEAD_ENV, DIFF = step(CI, "Is every changed file docs or markdown?")

# ---- D: the diff step ----------------------------------------------------------
with tempfile.TemporaryDirectory() as root:
    env = {"PATH": os.environ["PATH"], "HOME": root, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
    bare, work = os.path.join(root, "remote.git"), os.path.join(root, "work")

    def git(*a, cwd=work):
        return subprocess.run(["git", *a], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()

    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", bare], check=True, env=env)
    subprocess.run(["git", "init", "-q", "-b", "main", work], check=True, env=env)
    git("remote", "add", "origin", bare)
    git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=bare)

    def commit(*paths):
        for p in paths:
            full = os.path.join(work, p)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "a") as f:
                f.write("x\n")
            git("add", p)
        git("commit", "-q", "--allow-empty", "-m", " ".join(paths) or "empty")
        git("push", "-q", "origin", "main")
        return git("rev-parse", "HEAD")

    n = 0

    def run(before, sha, event="push", ref="refs/heads/main", full=False, **extra):
        """The step in a fresh checkout of sha: one commit, or (full) the
        whole history, as preflight checks it out."""
        global n
        n += 1
        repo, out = os.path.join(root, f"c{n}"), os.path.join(root, f"out{n}")
        subprocess.run(["git", "init", "-q", repo], check=True, env=env)
        git("remote", "add", "origin", "file://" + bare, cwd=repo)
        git("fetch", "-q", *([] if full else ["--depth=1"]), "origin", sha, cwd=repo)
        git("checkout", "-q", sha, cwd=repo)
        history = git("rev-list", "--count", "HEAD", cwd=repo)
        open(out, "w").close()
        p = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", DIFF], cwd=repo, capture_output=True, text=True,
                           env={**env, "EVENT": event, "REF": ref, "BEFORE": before, "PUSH_SHA": sha, "READ_TOKEN": "tok",
                                "GITHUB_SERVER_URL": "https://github.com", "GITHUB_OUTPUT": out, "BASE": "", "HEAD": "",
                                "CI_FULL_LABEL": "false", "MERGE_QUEUE": "true", "DOCS_ONLY_PATTERN": PATTERN,
                                "INTEGRATION_PATTERN": ".", "CODE_PATTERN": ".", "RELEASE_PATTERN": "^Makefile$",
                                "MQ_BASE": "", "MQ_HEAD": "",
                                "CI_COMPONENTS": "", "CI_AFFECTED_ALL_PATTERN": "", **extra})
        check(git("rev-list", "--count", "HEAD", cwd=repo) == history, f"D0 run {n}: the step leaves the checkout's history whole")
        return p.returncode, dict(x.split("=", 1) for x in open(out).read().splitlines()), p.stdout + p.stderr

    def docs(r):
        rc, o, _ = r
        return rc == 0 and (o["docs_push"], o["docs_only"], o["integration_paths"]) == ("true", "true", "false")

    def everything(r):
        rc, o, _ = r
        return rc == 0 and (o["docs_push"], o["docs_only"], o["integration_paths"],
                            o["code_paths"], o["go_paths"], o["components"]) == ("false", "false", "true", "true", "true", ",all,")

    a = commit("main.go", "README.md")
    b = commit("README.md", "docs/SPEC.md", "docs/a.png", "sdk/go/NOTES.md")
    c = commit("docs/b.md")
    d = commit("main.go", "docs/b.md")
    e = commit("docs/c.md")
    f = commit()
    git("mv", "main.go", "docs/main.go")
    g = commit()
    r = run(a, b)
    check(docs(r), f"D1 a docs-only push runs the docs checks: {r[1]}")
    check("tok" not in r[2].replace("x-access-token", ""), "D1 the token is not printed")
    check(docs(run(a, c)), "D2 a push of two docs-only commits")
    check(everything(run(b, d)), "D3 a push with one code file runs everything")
    check(everything(run(b, e)), "D4 a push whose last commit is docs and an earlier one is code runs everything")
    check(everything(run(f, g)), "D5 a code file moved into docs/ is a code change (--no-renames)")
    check(everything(run(e, f)), "D6 an empty diff runs everything")
    check(everything(run("0" * 40, b)), "D7 no previous commit runs everything")
    check(everything(run("", b)), "D8 an empty event.before runs everything")
    check(everything(run("1" * 40, b)), "D9 a previous commit that cannot be fetched runs everything")
    check(everything(run("--upload-pack=x", b)), "D10 a value that is no commit id runs everything")
    for event in ("merge_group", "schedule", "workflow_dispatch"):
        check(everything(run(a, b, event=event)), f"D11 {event} runs everything")
    check(everything(run(a, b, ref="refs/heads/x")), "D12 a push to another branch runs everything")
    check(docs(run(a, c, full=True)), "D14 a docs-only push in a full checkout")
    check(everything(run(b, d, full=True)), "D14 a push with one code file in a full checkout")
    check(everything(run("1" * 40, b, full=True)), "D14 a previous commit that cannot be fetched into a full checkout")
for line in ("REF: ${{ github.ref }}", "BEFORE: ${{ github.event.before }}", "PUSH_SHA: ${{ github.sha }}"):
    check(line in HEAD_ENV, f"D13 the step reads {line}")

# ---- G: CI Gate ----------------------------------------------------------------
gate = CI[CI.index("\n  ci-gate:\n"):]
body = gate[gate.index("          BAD=0\n"):gate.index("          exit $BAD\n")] + "          exit $BAD\n"
body = "\n".join(line[10:] for line in body.splitlines())
JOBS = re.findall(r"^ *check (\S+) +\"\$\{\{ needs\.\S+\.result \}\}\" (\w+)", body, re.M)
check(len(JOBS) >= 11 and "DOCS_PUSH: ${{ needs.preflight.outputs.docs_push == 'true' }}" in gate, f"G0 {len(JOBS)} jobs in CI Gate")


def ci_gate(results, docs_push="true"):
    script = re.sub(r"\$\{\{ needs\.(\S+)\.result \}\}", lambda m: results.get(m.group(1), "skipped"), body)
    env = {"PATH": os.environ["PATH"], "FULL_TIER": "true", "NIGHTLY": "false", "SCHEDULE": "false", "SCHEDULE_GUARD": "run",
           "PROOF": "", "DOCS_ONLY": docs_push, "DOCS_PUSH": docs_push, "DISPATCH": "false", "PUSH_MAIN": "true", "DRAFT": "false",
           "INTEGRATION_SEL": "true", "CODE_SEL": "true", "GO_SEL": "true", "IT_NONE": "false", "PULL": "false", "DIFF_EVENT": "false",
           "QUEUE": "false", "MQ_SKIP": "", "MQ_PROOF": "", "TOOLCHAIN_HIT": "false", "RUNNER_DOCKER": '"ubuntu-latest"',
           "SERVER_URL": "https://github.com"}
    p = subprocess.run(["bash", "-eo", "pipefail", "-c", script], env=env, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


ran = {"preflight": "success", "lint": "success", "lint-gates": "success"}
rc, out = ci_gate(ran)
check(rc == 0, f"G1 a docs-only push passes with preflight, Lint and Lint Gates alone:\n{out}")
for job in ran:
    for result in ("skipped", "failure", "cancelled"):
        check(ci_gate({**ran, job: result})[0] != 0, f"G2 {job} {result} fails a docs-only push")
for job, _ in JOBS:
    check(ci_gate({**ran, job: "failure"})[0] != 0, f"G3 a failed {job} fails a docs-only push")
allrun = {job: "success" for job, _ in JOBS}
for job, kind in JOBS:
    if kind in ("pr", "code", "full", "once"):
        check(ci_gate({**allrun, job: "skipped"}, "false")[0] != 0, f"G4 a skipped {job} fails any other push")

# ---- I: the conditions of ci.yml -----------------------------------------------
jobs = dict(re.findall(r"^  ([a-z-]+):\n((?:    .*\n|  *#.*\n|\n)+)", CI.split("\njobs:\n")[1], re.M))


def cond(job):
    m = re.search(r"^    if: (.*)$", jobs[job], re.M)
    return m.group(1) if m else ""


check("docs_push: ${{ steps.diff.outputs.docs_push }}" in jobs["preflight"], "I1 preflight hands docs_push on")
check("needs.preflight.outputs.docs_push != 'true'" in cond("toolchain"), "I2 no toolchain image is built")
for job in ("build", "unit-tests", "coverage", "integration-image", "integration", "template-harness"):
    check("needs.preflight.outputs.docs_only != 'true'" in cond(job), f"I3 {job} skips")
check("needs.integration-image.result == 'success'" in cond("integration"), "I3 integration skips with its image job")
check("github.event_name == 'workflow_dispatch'" in cond("soak"), f"I3 soak runs on a dispatch only: {cond('soak')}")
for job in ("lint", "lint-gates"):
    check("docs_only" not in cond(job) and "docs_push" not in cond(job), f"I4 {job} runs")
    steps = {re.match(r".*", s).group(0): s for s in re.split(r"^      - (?:name: )?", jobs[job], flags=re.M)[1:]}
    gets = needs = 0
    for name, s in steps.items():
        s = re.sub(r"^\s*#.*\n", "", s, flags=re.M)  # the last step carries the next job's comments
        m = re.search(r"^        if: (.*)$", s, re.M)
        when = m.group(1) if m else ""
        if 'TOOLCHAIN_IMAGE=' in s and "GITHUB_ENV" in s:
            gets += 1
            check("needs.preflight.outputs.docs_push != 'true'" in when, f"I5 {job} gets no image on a docs-only push: {name}")
        elif re.search(r"in-toolchain-image\.sh|\$TOOLCHAIN_IMAGE|^ *(?:run: )?make (?!-s)", s, re.M):
            needs += 1
            check("env.TOOLCHAIN_IMAGE != ''" in when, f"I6 a {job} step that needs the image skips without it: {name}")
    check(gets == 2 and needs >= 1, f"I6 {job}: {gets} steps get the image, {needs} need it")
m = re.search(r"^        if: (.*)$", steps["Releasability (private patterns)"], re.M)
check(not m or "TOOLCHAIN_IMAGE" not in m.group(1), "I7 the docs check runs: Releasability (private patterns), in lint-gates")

# ---- P: one rule everywhere ----------------------------------------------------
check(PATTERN == r"(\.md$|^docs/)", f"P1 the pinned pattern: {PATTERN}")
for name in ("signatures.yml", "codeql.yml", "toolchain-image.yml"):
    on = read(name).split("\non:\n")[1].split("\nconcurrency:")[0]
    check(re.findall(r"paths-ignore: (.*)", on) == ["['**.md', 'docs/**']"], f"P2 {name} ignores the same paths, once")
    push = re.search(r"^  push:\n((?:    .*\n)+)", on, re.M).group(1)
    check("paths-ignore" in push and "branches: [main]" in push, f"P2 {name}: on its push only")

print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
