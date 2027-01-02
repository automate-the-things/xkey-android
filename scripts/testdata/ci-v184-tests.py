# SPDX-License-Identifier: AGPL-3.0-only
"""ci.yml v1.84.0: the CODE_PATTERN scope, and ci:full keeping the path scopes
under the merge queue.

Tenant Agent order, ruling 1894. The preflight step `Is every changed file
docs or markdown?` is read out of ci.yml and run under bash -e against a
temporary git repository; CI Gate's `Fail closed on any non-success` is run
with its needs' results substituted.

  S0  the shape: CODE_PATTERN defaults to `.`; preflight exports code_paths;
      the diff step reads CI_MERGE_QUEUE; image, template-harness and
      Integration skip on code_paths false; the build-tag assertion skips and
      the releasability test runs on it; CI Gate reads it as CODE_SEL.
  C1  queue, a diff that misses CODE_PATTERN: code_paths=false and
      integration_paths=false.
  C2  queue, a diff with one file matching CODE_PATTERN: code_paths=true.
  C3  no queue (CI_MERGE_QUEUE unset or not `true`): code_paths=true whatever
      the diff.
  C4  queue, the default `.`: code_paths=true.
  C5  queue, an empty CODE_PATTERN: code_paths=true (matches every file).
  C6  queue, a CODE_PATTERN grep refuses: code_paths=true (an error runs).
  C7  queue, an unreadable diff: code_paths=true, docs_only=false.
  C8  push and merge_group: code_paths=true, integration_paths=true.
  F1  queue, ci:full, docs-only diff: docs_only=true, integration_paths=false.
  F2  queue, ci:full, a code diff that misses LINT_GATES_PATTERN:
      lint_gates=false, docs_only=false, integration_paths by its pattern.
  F3  no queue, ci:full, docs-only diff: docs_only=false, lint_gates=true,
      code_paths=true (v1.41, unchanged).
  F4  no queue, no label, docs-only diff: docs_only=true (v1.24, unchanged).
  G1  CI Gate, PR, CODE_SEL false: skipped code jobs pass.
  G2  CI Gate, PR, CODE_SEL false: a skipped `pr` job still fails.
  G3  CI Gate, merge_group: CODE_SEL false (never set there) proves nothing:
      a skipped code job fails.
  G4  CI Gate, ci:full PR under the queue, docs-only: a skipped Integration
      passes as `full` on integration_paths false.
  R1  (xkey-android) queue, a PR that changes one release path only:
      release_paths=true and docs_only=false, and the build job's paths term
      holds (a release workflow alone leaves code_paths false), so the job
      runs release-check. With both outputs false the term does not hold.
  R2  merge_group, a release path between the group's base and head:
      release_paths=true.
  R3  merge_group, no release path: release_paths=false.
  R4  merge_group, an unreadable diff: release_paths=true.
  R5  push: release_paths=false.
  R6  the bundletool, release-check and sbom steps run on a pull request and a
      merge_group run when release_paths is true, and only then.
  R7  the sbom step comes after release-check and runs make sbom online, in a
      container that has the network and none of git's configuration; no other
      step of the build job but R8's has the network.
  R8  the licence-check step comes after the sbom step and runs make
      licence-check in the same kind of container: on a pull request when
      release_paths is true, and on every other event always. CI Gate fails
      when the build job fails.

Adapted for xkey-android (the handbook's copy, changed only where this
ci.yml differs): S0 accepts any CODE_PATTERN value (this repository narrows
it) and names this file's code jobs (build, unit-tests, coverage,
template-harness; Integration skips through integration_paths, which
ci-tier-test.sh pins); there is no releasability or build-tag step
and no lint-gates scope, so those S0 checks and F2's and F3's lint_gates terms are
dropped; G1 names build for image. CI Gate reads CODE_SEL with no event
here (preflight never sets code_paths false off a pull request, C8), so G3
runs the merge_group gate with the CODE_SEL that run gets, true.

Run: python3 -I scripts/testdata/ci-v184-tests.py [ci.yml]
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
YML = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(HERE), "ci.yml")
FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


TEXT = open(YML).read()


def job_block(name):
    i = TEXT.find("\n  " + name + ":\n")
    if i < 0:
        sys.exit("FAIL: no job " + name)
    m = re.compile(r"\n  [a-z][\w-]*:\n").search(TEXT, i + 1)
    return TEXT[i:m.start() if m else len(TEXT)]


def step_script(text, name):
    m = re.search(r"\n      - name: " + re.escape(name) + r"\n(?:        [^\n]*\n|          [^\n]*\n)*?        run: \|\n((?:          [^\n]*\n|\n)*)", text)
    if not m:
        sys.exit("FAIL: no step " + name)
    return "\n".join(line[10:] for line in m.group(1).splitlines()) + "\n"


def job_if(name):
    m = re.search(r"\n    if: \$\{\{(.*)\}\}", job_block(name))
    return m.group(1) if m else ""


# S0: shape.
check(re.search(r"\n  CODE_PATTERN: '[^'\n]*'\n", TEXT) is not None, "S0 CODE_PATTERN is set")
pre = job_block("preflight")
check("      code_paths: ${{ steps.diff.outputs.code_paths }}" in pre, "S0 preflight exports code_paths")
check("MERGE_QUEUE: ${{ vars.CI_MERGE_QUEUE }}" in pre, "S0 the diff step reads CI_MERGE_QUEUE")
for job in ("build", "unit-tests", "coverage", "template-harness"):
    check("needs.preflight.outputs.code_paths != 'false'" in job_if(job), f"S0 {job} skips on code_paths false")
gate = job_block("ci-gate")
check("CODE_SEL: ${{ needs.preflight.outputs.code_paths != 'false' }}" in gate, "S0 CI Gate reads CODE_SEL")

DIFF = step_script(pre, "Is every changed file docs or markdown?")


def git(d, *a):
    subprocess.run(["git", "-C", d, *a], check=True, capture_output=True)


def scenario(files, event="pull_request", full="false", queue="true", code=r"\.go$|(^|/)go\.(mod|sum)$|^Makefile$",
             integ=r"^pkg/", bad_base=False):
    with tempfile.TemporaryDirectory() as d:
        git(d, "init", "-q", "-b", "main")
        git(d, "config", "user.email", "t@example.invalid")
        git(d, "config", "user.name", "t")
        git(d, "config", "commit.gpgsign", "false")
        for f in ("go.mod", "main.go", "README.md", "Makefile"):
            open(os.path.join(d, f), "w").write("base\n")
        git(d, "add", "-A")
        git(d, "commit", "-qm", "base")
        base = subprocess.run(["git", "-C", d, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        for f in files:
            p = os.path.join(d, f)
            os.makedirs(os.path.dirname(p) or d, exist_ok=True)
            open(p, "a").write("change\n")
        git(d, "add", "-A")
        git(d, "commit", "-qm", "head")
        head = subprocess.run(["git", "-C", d, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        out = os.path.join(d, "out")
        # As in ci.yml: a merge_group run has only the group's base and head.
        names = ("MQ_BASE", "MQ_HEAD") if event == "merge_group" else ("BASE", "HEAD")
        env = dict(os.environ, BASE="", HEAD="", MQ_BASE="", MQ_HEAD="")
        env.update(zip(names, (("0" * 40 if bad_base else base), head)))
        env.update(EVENT=event, CI_FULL_LABEL=full, MERGE_QUEUE=queue, GITHUB_OUTPUT=out, CODE_PATTERN=code,
                   DOCS_ONLY_PATTERN=r"(\.md$|^docs/)", LINT_GATES_PATTERN=r"^scripts/",
                   INTEGRATION_PATTERN=integ)
        r = subprocess.run(["bash", "-e", "-c", DIFF], cwd=d, env=env, capture_output=True, text=True)
        o = dict(l.split("=", 1) for l in open(out).read().split()) if os.path.exists(out) else {}
        return r.returncode, o


JS = ["sdk/javascript/package-lock.json"]
rc, o = scenario(JS)
check(rc == 0 and o.get("code_paths") == "false" and o.get("integration_paths") == "false" and o.get("docs_only") == "false",
      "C1 queue, lock file only: code_paths=false, integration_paths=false")
rc, o = scenario(JS + ["pkg/a.go"])
check(rc == 0 and o.get("code_paths") == "true", "C2 queue, one Go file: code_paths=true")
for q in ("", "false", "TRUE"):
    rc, o = scenario(JS, queue=q)
    check(rc == 0 and o.get("code_paths") == "true", f"C3 CI_MERGE_QUEUE={q!r}: code_paths=true")
rc, o = scenario(JS, code=".")
check(rc == 0 and o.get("code_paths") == "true", "C4 the default '.': code_paths=true")
rc, o = scenario(JS, code="")
check(rc == 0 and o.get("code_paths") == "true", "C5 an empty CODE_PATTERN: code_paths=true")
rc, o = scenario(JS, code="(")
check(rc == 0 and o.get("code_paths") == "true", "C6 a CODE_PATTERN grep refuses: code_paths=true")
rc, o = scenario(JS, bad_base=True)
check(rc == 0 and o.get("code_paths") == "true" and o.get("docs_only") == "false", "C7 an unreadable diff: code_paths=true")
for ev in ("push", "merge_group"):
    rc, o = scenario(JS, event=ev)
    check(rc == 0 and o.get("code_paths") == "true" and o.get("integration_paths") == "true",
          f"C8 {ev}: code_paths=true, integration_paths=true")

rc, o = scenario(["docs/plan.md"], full="true")
check(rc == 0 and o.get("docs_only") == "true" and o.get("integration_paths") == "false",
      "F1 queue, ci:full, docs-only: docs_only=true, integration_paths=false")
rc, o = scenario(["pkg/a.go"], full="true")
check(rc == 0 and o.get("docs_only") == "false" and o.get("integration_paths") == "true"
      and o.get("code_paths") == "true", "F2 queue, ci:full, pkg Go file: integration_paths=true")
rc, o = scenario(["cmd/a.go"], full="true")
check(rc == 0 and o.get("integration_paths") == "false", "F2 queue, ci:full, a file outside INTEGRATION_PATTERN: integration_paths=false")
rc, o = scenario(["docs/plan.md"], full="true", queue="")
check(rc == 0 and o.get("docs_only") == "false" and o.get("code_paths") == "true",
      "F3 no queue, ci:full, docs-only: every scope off (v1.41)")
rc, o = scenario(["docs/plan.md"], queue="")
check(rc == 0 and o.get("docs_only") == "true", "F4 no queue, no label, docs-only: docs_only=true (v1.24)")

# The release build scope (xkey-android), with this workflow's own patterns.
def pattern(name):
    return re.search(r"\n +" + name + r": '([^'\n]*)'\n", TEXT).group(1)


def release_scenario(files, event, **kw):
    os.environ["RELEASE_PATTERN"] = pattern("RELEASE_PATTERN")
    try:
        return scenario(files, event=event, code=pattern("CODE_PATTERN"), **kw)
    finally:
        del os.environ["RELEASE_PATTERN"]


def holds(cond, event, release_paths, code_paths=""):
    """A build condition, evaluated for an event and the two paths outputs."""
    for old, new in (("!cancelled()", "True"), ("env.TOOLCHAIN_IMAGE", "'image'"),
                     ("needs.preflight.outputs.code_paths", repr(code_paths)),
                     ("github.event_name", repr(event)), ("needs.preflight.outputs.release_paths", repr(release_paths)),
                     ("&&", "and"), ("||", "or")):
        cond = cond.replace(old, new)
    return eval(cond, {"__builtins__": {}})


build_if = re.search(r"\n    if: \$\{\{(.*)\}\}\n", job_block("build")).group(1)
build_paths, = (t for t in build_if.split(" && ") if "code_paths" in t)
check(not holds(build_paths, "pull_request", "false", "false"), "R1 queue, PR with neither path: no build job")
for f in (".github/workflows/release.yml", ".github/workflows/release-on-push.yml", "Makefile",
          "scripts/release-check.sh", "scripts/release-version.sh", "scripts/release-bundle-verify.sh",
          "scripts/sbom-check.sh", "scripts/tool-pins.sh", "app/build.gradle.kts", "build.gradle.kts", "settings.gradle.kts",
          "gradle.properties", "gradle/verification-metadata.txt", "build/docker/devcontainer/Dockerfile",
          "app/src/main/cpp/CMakeLists.txt", "app/src/main/cpp/argon2_jni.c", "app/src/main/cpp/argon2/SHA256SUMS",
          "app/src/main/cpp/argon2/src/blake2/blake2b.c",
          "app/src/main/res/raw/third_party_notices.md", "docs/licence-allowlist", "scripts/licence-check.sh",
          "scripts/notices.sh", "scripts/notices.init.gradle", "scripts/licences.jq", "scripts/licence-texts/known.tsv"):
    rc, o = release_scenario([f], "pull_request")
    check(rc == 0 and o.get("release_paths") == "true" and o.get("docs_only") == "false" and
          holds(build_paths, "pull_request", o["release_paths"], o.get("code_paths")),
          f"R1 queue, PR with only {f}: release_paths=true and the build job runs")
rc, o = release_scenario([".github/workflows/release.yml"], "merge_group")
check(rc == 0 and o.get("release_paths") == "true", "R2 merge_group, a release path: release_paths=true")
rc, o = release_scenario(["app/src/main/kotlin/Main.kt"], "merge_group")
check(rc == 0 and o.get("release_paths") == "false", "R3 merge_group, no release path: release_paths=false")
rc, o = release_scenario(["app/src/main/kotlin/Main.kt"], "merge_group", bad_base=True)
check(rc == 0 and o.get("release_paths") == "true", "R4 merge_group, an unreadable diff: release_paths=true")
rc, o = release_scenario([".github/workflows/release.yml"], "push")
check(rc == 0 and o.get("release_paths") == "false", "R5 push: release_paths=false")
for step in ("Fetch the pinned bundletool", "make release-check", "make sbom"):
    m = re.search(r"\n      - name: " + step + r"\n        if: \$\{\{(.*)\}\}\n", job_block("build"))
    cond = m.group(1).strip() if m else "False"
    for ev in ("pull_request", "merge_group"):
        check(holds(cond, ev, "true") and not holds(cond, ev, "false"), f"R6 {step}, {ev}: runs on release_paths alone")
build = job_block("build")
steps = re.split(r"\n      - ", build)
names = [s.split("\n", 1)[0] for s in steps]
sbom = steps[names.index("name: make sbom")] if names.count("name: make sbom") == 1 else ""
check(sbom != "" and "name: make release-check" in names and
      names.index("name: make release-check") < names.index("name: make sbom") < names.index("name: Tear down"),
      "R7 one make sbom step, after make release-check and before Tear down")
check("\n        run: scripts/in-toolchain-image.sh \"$TOOLCHAIN_IMAGE\" \"make sbom GRADLE_OFFLINE=\"\n" in sbom + "\n",
      "R7 make sbom runs in the toolchain image, with Gradle online")
check("\n          IN_IMAGE_NETWORK: bridge\n" in sbom, "R7 make sbom's container has the network")
for v in ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"):
    check(f"\n          {v}: \"\"\n" in sbom, f"R7 make sbom's container gets no {v}")
licence = steps[names.index("name: make licence-check")] if names.count("name: make licence-check") == 1 else ""
check(build.count("IN_IMAGE_NETWORK") == 2 and sbom.count("IN_IMAGE_NETWORK") == 1 and licence.count("IN_IMAGE_NETWORK") == 1,
      "R7 no step of the build job but make sbom and make licence-check sets IN_IMAGE_NETWORK")
check(licence != "" and names.index("name: make sbom") < names.index("name: make licence-check") < names.index("name: Tear down"),
      "R8 one make licence-check step, after make sbom and before Tear down")
check("\n        run: scripts/in-toolchain-image.sh \"$TOOLCHAIN_IMAGE\" \"make licence-check GRADLE_OFFLINE=\"\n" in licence + "\n",
      "R8 make licence-check runs in the toolchain image, with Gradle online")
check("\n          IN_IMAGE_NETWORK: bridge\n" in licence, "R8 make licence-check's container has the network")
for v in ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"):
    check(f"\n          {v}: \"\"\n" in licence, f"R8 make licence-check's container gets no {v}")
check("continue-on-error" not in licence, "R8 a failed make licence-check fails the build job")
m = re.search(r"\n        if: \$\{\{(.*)\}\}\n", licence)
cond = m.group(1).strip() if m else "False"
check(holds(cond, "pull_request", "true") and not holds(cond, "pull_request", "false"),
      "R8 make licence-check, pull_request: runs on release_paths alone")
for ev in ("push", "merge_group", "schedule", "workflow_dispatch"):
    check(holds(cond, ev, "true") and holds(cond, ev, "false"), f"R8 make licence-check, {ev}: always runs")

GATE = step_script(gate, "Fail closed on any non-success")


def run_gate(results, event, **kw):
    s = re.sub(r"\$\{\{ needs\.([\w-]+)\.result \}\}", lambda m: results.get(m.group(1), "success"), GATE)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "FULL_TIER": "false", "NIGHTLY": "false",
           "DRAFT": "false", "SCHEDULE": "false", "SCHEDULE_GUARD": "run", "PROOF": "", "DOCS_ONLY": "false",
           "LINT_GATES_SEL": "true", "INTEGRATION_SEL": "true", "CODE_SEL": "true",
           "PULL": "true" if event == "pull_request" else "false",
           "DIFF_EVENT": "true" if event in ("pull_request", "merge_group") else "false",
           "QUEUE": "true" if event == "merge_group" else "false", "MQ_SKIP": "", "MQ_PROOF": ""}
    env.update(kw)
    r = subprocess.run(["bash", "-e", "-c", s], env=env, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


base = {"soak": "skipped", "integration": "skipped"}
rc, log = run_gate(dict(base, build="skipped", **{"template-harness": "skipped"}), "pull_request", CODE_SEL="false")
check(rc == 0 and "SKIP build (no changed file matches CODE_PATTERN" in log, "G1 PR, CODE_SEL false: skipped code jobs pass")
rc, log = run_gate(dict(base, build="skipped", lint="skipped"), "pull_request", CODE_SEL="false")
check(rc != 0 and "FAIL lint (skipped)" in log, "G2 PR, CODE_SEL false: a skipped pr job fails")
rc, log = run_gate(dict(base, build="skipped"), "merge_group", FULL_TIER="true", CODE_SEL="true")
check(rc != 0 and "FAIL build (skipped)" in log, "G3 merge_group: CODE_SEL proves nothing")
rc, log = run_gate(dict(base, build="skipped", **{"template-harness": "skipped"}), "pull_request",
                   FULL_TIER="true", DOCS_ONLY="true", LINT_GATES_SEL="false", INTEGRATION_SEL="false")
check(rc == 0 and "SKIP integration (no changed file matches INTEGRATION_PATTERN" in log,
      "G4 ci:full PR under the queue, docs-only: a skipped Integration passes")

print(f"ci-v184-tests: {len(FAILS)} failure(s)")
sys.exit(1 if FAILS else 0)
