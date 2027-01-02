# SPDX-License-Identifier: AGPL-3.0-only
"""ci.yml v1.85.0 and ci-image-cache.sh v6: an image is built at most once per
run, and normally not at all (adapted to xkey-android).

Tenant Agent order, rulings 1894 and 1901. Pure Python and bash with stub
make, docker and curl: no daemon, no network. Steps are read out of ci.yml
and run under bash with their inputs set.

  T1  preflight resolves the toolchain image once, read-only (packages: read),
      on a run the hold step did not hold, and exports toolchain_ref and
      toolchain_hit; a trusted run (IMAGE_FRESH=true) always misses.
  T2  a hit builds nothing: the toolchain job runs only on toolchain_hit
      false, and every consumer's build step runs only when its pull step
      missed; the pull with the resolved IMAGE_REF pulls by digest, with no
      lookup and no build.
  T3  a miss builds exactly once: the toolchain job builds once and hands
      the image over as an artifact with its id; every consumer (lint, build,
      unit-tests, coverage, lint-gates) needs the toolchain job, carries the
      three handover terms and takes IMAGE_REF, IMAGE_TAR and IMAGE_ID; a
      consumer that cannot take a handed-over image fails and never builds;
      a loaded image with another id fails; a trusted run takes the handover
      and records its id for `make -s toolchain-image-id`.
  T4  the read path tries main's tag for the content hash: `<hash>-main`,
      the local tag's tag without this repository's `pr-` prefix.
  T5  no pull request or merge_group run pushes: publish refuses every
      event but a push or dispatch on main, and the integration image
      always; ci.yml holds no packages: write; the toolchain job has no
      packages permission.
  T6  the integration family: integration-image builds the image once and
      hands it (with the two package index sums its tag hashed) to
      integration and soak, which need it, take it and fail rather than
      build a second copy on a hosted runner; it runs wherever Integration
      or Soak runs; it has no ghcr.io copy.
  T7  CI Gate still requires every job: its needs are every job but itself
      and failure-issue, each with a check line; a skipped toolchain job
      passes (`once`), a failed one fails, and a skipped integration-image
      job fails a full-tier run.
  C1  not applicable: no Go job here, so no hosted Go cache; no job saves an
      Actions cache.
  C2  trust classes: CI_CACHE_CLASS is `main` (push), `mq` (merge_group) or
      `pr` in every toolchain job; in-toolchain-image.sh v7 mounts only its
      own class writable, and seeds an empty pr or mq volume from main's
      read-only; a merge_group run never mounts a pr volume.
  C3  a held local tag: a pr job may use it; a main or mq job uses it only
      when main's published digest is that image, and otherwise untags it
      and pulls or builds.
  C4  not applicable: no Go job here, so no pool Go cache to scope.
  S1  v1.85.2: a job whose if: uses the status function or always() names
      every job in its needs as `needs.<job>.result == 'success'` (or the
      handover form for toolchain); only CI Gate and failure-issue are
      exempt. integration and soak carry the terms.
  S2  v1.85.2: no job without a status function has the toolchain job up
      its needs chain.
  T8  v1.85.2: CI Gate fails a job the selected tier requires that reports
      `skipped` (integration on the full tier, the toolchain job on a hosted
      registry miss); a toolchain skip passes on a hit, a pool run, off
      github.com, or a queue run that proved every consumer.
  (v1.86.0: queue-sweep is not in CI Gate's needs; ci-image-cache.sh v8's
  save runs scripts/ci-image-history.sh, a stub here.)

Run: python3 -I scripts/testdata/ci-v185-tests.py [ci.yml ci-image-cache.sh in-toolchain-image.sh]
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(os.path.dirname(HERE))
ARGS = sys.argv[1:]
CI_PATH = os.path.abspath(ARGS[0]) if len(ARGS) > 0 else os.path.join(TOP, ".github", "workflows", "ci.yml")
CACHE = os.path.abspath(ARGS[1]) if len(ARGS) > 1 else os.path.join(TOP, "scripts", "ci-image-cache.sh")
INTC = os.path.abspath(ARGS[2]) if len(ARGS) > 2 else os.path.join(TOP, "scripts", "in-toolchain-image.sh")
TEXT = open(CI_PATH).read()
FAILS = []
DIGEST = "sha256:" + "a" * 64
CONSUMERS = ("lint", "build", "unit-tests", "coverage", "lint-gates")
HANDOVER = ("!cancelled() && needs.preflight.result == 'success' && "
            "contains(fromJSON('[\"success\",\"skipped\"]'), needs.toolchain.result)")


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def job_block(name):
    i = TEXT.find("\n  " + name + ":\n")
    if i < 0:
        return ""
    m = re.compile(r"\n  [a-z][\w-]*:\n").search(TEXT, i + 1)
    return TEXT[i:m.start() if m else len(TEXT)]


def job_if(name):
    m = re.search(r"\n    if: \$\{\{(.*)\}\}", job_block(name))
    return m.group(1) if m else ""


def job_needs(name):
    m = re.search(r"\n    needs: (?:\[([^\]\n]*)\]|([\w-]+))", job_block(name))
    if not m:
        return []
    return [n.strip() for n in (m.group(1) or m.group(2)).split(",")]


def step(block, name):
    """The step's text, from its `- name:` to the next step."""
    i = block.find("\n      - name: " + name + "\n")
    if i < 0:
        return ""
    m = re.compile(r"\n      - (?:name|uses|if): ").search(block, i + 1)
    return block[i:m.start() if m else len(block)]


def step_script(block, name):
    m = re.search(r"\n      - name: " + re.escape(name) + r"\n(?:        [^\n]*\n)*?        run: \|\n((?:          [^\n]*\n|\n)*)", block)
    if not m:
        return ""
    return "\n".join(line[10:] for line in m.group(1).splitlines()) + "\n"


def jobs():
    j = TEXT.index("\njobs:\n")
    return re.findall(r"\n  ([a-z][\w-]*):\n", TEXT[j:])


# ---- stubs ------------------------------------------------------------------
MAKE = r"""#!/bin/bash
echo "make $*" >> "$STUB_DIR/log"
case "$*" in
"-s toolchain-image") echo "$TC_LOCAL"; exit 0 ;;
"-s it-image") echo "$IT_LOCAL"; exit 0 ;;
esac
case "$1" in docker-build*) echo "BUILD $*" >> "$STUB_DIR/log" ;; esac
exit 0
"""
DOCKER = r"""#!/bin/bash
echo "docker $*" >> "$STUB_DIR/log"
st=$STUB_DIR/daemon; mkdir -p "$st"
key() { printf '%s' "$1" | tr '/:@' '___'; }
case "$1" in
image)
  if [ "$2" = inspect ]; then
    t=${@: -1}; [ -f "$st/$(key "$t")" ] || exit 1
    cat "$st/$(key "$t")"; exit 0
  fi
  if [ "$2" = rm ]; then rm -f "$st/$(key "${@: -1}")"; fi
  exit 0 ;;
load) f=${@: -1}; read -r t id < "$f"; echo "$id" > "$st/$(key "$t")"; exit 0 ;;
save) o=$3; t=$4; printf '%s %s\n' "$t" "$(cat "$st/$(key "$t")")" > "$o"; exit 0 ;;
pull) t=${@: -1}; echo "sha256:pulled" > "$st/$(key "$t")"; exit 0 ;;
tag) cp "$st/$(key "$2")" "$st/$(key "$3")"; exit 0 ;;
login) cat >/dev/null; exit 0 ;;
manifest) exit 1 ;;
esac
exit 0
"""
CURL = r"""#!/bin/bash
cat >/dev/null
echo "curl $*" >> "$STUB_DIR/log"
case "$*" in
*ghcr.io/token*) echo '{"token":"T"}'; exit 0 ;;
*/manifests/*)
  for a in "$@"; do case $a in https://*) u=$a ;; esac; done
  if [ -n "${STUB_HAVE:-}" ] && [ "${u##*/manifests/}" = "$STUB_HAVE" ]; then
    printf 'HTTP/2 200\r\ndocker-content-digest: %s\r\n\r\n' "$STUB_DIGEST"; exit 0
  fi
  exit 22 ;;
esac
exit 0
"""


def sandbox(d):
    repo = os.path.join(d, "repo")
    os.makedirs(os.path.join(repo, "scripts"))
    os.makedirs(os.path.join(d, "bin"))
    shutil.copy(CACHE, os.path.join(repo, "scripts", "ci-image-cache.sh"))
    for name, body in (("make", MAKE), ("docker", DOCKER), ("curl", CURL)):
        p = os.path.join(d, "bin", name)
        with open(p, "w") as f:
            f.write(body)
        os.chmod(p, 0o755)
    for name in ("install-trivy.sh", "ci-image-history.sh"):
        p = os.path.join(repo, "scripts", name)
        with open(p, "w") as f:
            f.write('#!/bin/sh\necho "%s $*" >> "$STUB_DIR/log"\n' % name)
        os.chmod(p, 0o755)
    return repo


def run_cache(args, held=(), **kw):
    with tempfile.TemporaryDirectory() as d:
        repo = sandbox(d)
        os.makedirs(os.path.join(d, "daemon"))
        for tag, iid in held:
            with open(os.path.join(d, "daemon", tag.replace("/", "_").replace(":", "_").replace("@", "_")), "w") as f:
                f.write(iid + "\n")
        env = {"PATH": os.path.join(d, "bin") + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
               "STUB_DIR": d, "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "Org/Repo",
               "TC_LOCAL": "repo-toolchain:pr-abc", "GHCR_TOKEN": "<stub>",
               "IT_LOCAL": "repo-ci-it:pr-def", "STUB_DIGEST": DIGEST, "HOME": d}
        tar = kw.pop("TAR_CONTENT", None)
        if tar is not None:
            with open(os.path.join(d, "img.tar"), "w") as f:
                f.write(tar)
            env["IMAGE_TAR"] = os.path.join(d, "img.tar")
        env.update({k: v.replace("@TMP@", d) for k, v in kw.items()})
        r = subprocess.run(["bash", "scripts/ci-image-cache.sh", *args], cwd=repo, env=env, capture_output=True, text=True)
        log = open(os.path.join(d, "log")).read().splitlines() if os.path.exists(os.path.join(d, "log")) else []
        iid = {}
        ids = os.path.join(d, "ids")
        if os.path.isdir(ids):
            for f in os.listdir(ids):
                iid[f] = open(os.path.join(ids, f)).read().strip()
        return r.returncode, r.stdout, r.stderr, log, iid


def builds(log):
    return [l for l in log if l.startswith("BUILD ")]


def run_step(script, **kw):
    """A step's script under bash -e with stub make and docker; returns rc, stdout, log."""
    with tempfile.TemporaryDirectory() as d:
        sandbox(d)
        env = {"PATH": os.path.join(d, "bin") + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"), "STUB_DIR": d,
               "RUNNER_TEMP": d, "GITHUB_ENV": os.path.join(d, "env"), "GITHUB_OUTPUT": os.path.join(d, "out"),
               "TC_LOCAL": "repo-toolchain:pr-abc", "IT_LOCAL": "repo-ci-it:pr-def", "IT_IMAGE": "repo-ci-it:pr-def",
               "IMAGE_ID_DIR": os.path.join(d, "ids")}
        env.update(kw)
        r = subprocess.run(["bash", "-e", "-c", script], cwd=os.path.join(d, "repo"), env=env, capture_output=True, text=True)
        log = open(os.path.join(d, "log")).read() if os.path.exists(os.path.join(d, "log")) else ""
        return r.returncode, r.stdout, log


# ---- T1 preflight resolves once ---------------------------------------------
pre = job_block("preflight")
res = step(pre, "Resolve the toolchain image once (v1.85.0)")
perm = re.search(r"    permissions:\n((?:      .*\n)+)", pre)
check(perm is not None and "packages: read" in perm.group(1), "T1 preflight reads packages (read-only)")
check("toolchain_ref: ${{ steps.toolchain.outputs.ref }}" in pre and "toolchain_hit: ${{ steps.toolchain.outputs.hit }}" in pre,
      "T1 preflight exports toolchain_ref and toolchain_hit")
check("scripts/ci-image-cache.sh resolve toolchain" in res and "if: ${{ steps.hold.outputs.reason == '' }}" in res
      and "GHCR_TOKEN: ${{ secrets.GITHUB_TOKEN }}" in res and "PROOF: ${{ steps.guard.outputs.proof }}" in res,
      "T1 the resolve step runs once, on a run the hold step did not hold, with the job token")
sc = step_script(pre, "Resolve the toolchain image once (v1.85.0)")
rc, out, log = run_step(sc, PROOF="12", SERVER="https://github.com")
check(rc == 0 and "make" not in log and not out.strip(), "T1 a proven push to main resolves nothing (the toolchain job skips)")
rc, out, err, log, _ = run_cache(["resolve", "toolchain"], STUB_HAVE="abc-main")
check(rc == 0 and out.strip() == f"ghcr.io/org/repo/toolchain@{DIGEST}" and not [l for l in log if l.startswith("docker")],
      f"T1 resolve prints main's digest reference and needs no daemon ({rc}, {out!r}, {log})")
rc, out, err, log, _ = run_cache(["resolve", "toolchain"])
check(rc == 1 and out == "", f"T1 resolve exits 1 on a miss ({rc}, {out!r})")
rc, out, err, log, _ = run_cache(["resolve", "toolchain"], STUB_HAVE="abc-main", IMAGE_FRESH="true")
check(rc == 1 and out == "" and not [l for l in log if l.startswith("curl")],
      f"T1 a trusted run (IMAGE_FRESH=true) misses on purpose and looks nothing up ({rc}, {out!r})")

# ---- T2 a hit builds nothing ------------------------------------------------
tc_if = job_if("toolchain")
check("needs.preflight.outputs.toolchain_hit == 'false'" in tc_if, "T2 the toolchain job runs only on a miss")
for name in CONSUMERS:
    b = job_block(name)
    m = re.search(r"\n      - name: Build the toolchain image\n        if: \$\{\{ (.*?) \}\}", b)
    check(m is not None and "steps.tcache.outputs.hit != 'true'" in m.group(1), f"T2 {name} builds no toolchain image on a hit")
rc, out, err, log, _ = run_cache(["pull"], IMAGE_REF=f"ghcr.io/org/repo/toolchain@{DIGEST}")
check(rc == 0 and f"docker pull -q ghcr.io/org/repo/toolchain@{DIGEST}" in log
      and not [l for l in log if l.startswith("curl")] and not builds(log),
      f"T2 pull with the resolved reference pulls by digest, looks nothing up and builds nothing ({rc}, {log})")
rc, out, err, log, _ = run_cache(["pull"], IMAGE_REF="ghcr.io/other/repo/toolchain@" + DIGEST)
check(rc != 0 and not [l for l in log if l.startswith("docker pull")], "T2 a reference to another repository's image is refused")

# ---- T3 a miss builds exactly once ------------------------------------------
tc = job_block("toolchain")
check(tc.count("make docker-build-toolchain") == 1 and "scripts/ci-image-cache.sh save toolchain" in tc
      and "actions/upload-artifact@" in tc and "retention-days: 1" in tc and "if-no-files-found: error" in tc,
      "T3 the toolchain job builds once and uploads the image with its id")
check("runs-on: ubuntu-latest" in tc and "!contains(needs.preflight.outputs.runner_docker, 'self-hosted')" in tc_if,
      "T3 the toolchain job is GitHub-hosted and skips when the image jobs run on a pool (ruling 862)")
check("needs.preflight.outputs.proof == ''" in tc_if and "needs.preflight.outputs.hold == ''" in tc_if,
      "T3 the toolchain job skips on a held run and a proven push to main")
skip_all = " && ".join(f"contains(needs.preflight.outputs.mq_skip, ',{n},')" for n in CONSUMERS)
check("!(" + skip_all + ")" in tc_if, "T3 a queue run skips the toolchain job only when every consumer was proven")
for name in CONSUMERS:
    b = job_block(name)
    check("toolchain" in job_needs(name), f"T3 {name} needs the toolchain job")
    check("IMAGE_REF: ${{ needs.preflight.outputs.toolchain_ref }}" in b and "IMAGE_ID: ${{ needs.toolchain.outputs.id }}" in b
          and "handoff-toolchain/toolchain.tar" in b and "name: ${{ needs.toolchain.outputs.artifact }}" in b,
          f"T3 {name} takes the resolved digest or the run's one build")
    i = job_if(name)
    check(HANDOVER in i and i.index(HANDOVER) > i.index("needs.preflight.outputs.proof == ''"),
          f"T3 {name} carries the three handover terms after its tier's terms")
    # Its build step, against a stub make: a handed-over image it could not
    # take fails the step before any build.
    script = step_script(b, "Build the toolchain image")
    rc, out, log = run_step(script, HANDED_OVER="toolchain-image-1", RUNNER_ENVIRONMENT="github-hosted")
    check(rc != 0 and "BUILD" not in log and "no job builds a second copy" in out,
          f"T3 {name}: a hosted job that could not take the handed-over image fails and builds nothing")
    rc, out, log = run_step(script, HANDED_OVER="toolchain-image-1", RUNNER_ENVIRONMENT="self-hosted")
    check(rc == 0 and log.count("BUILD docker-build-toolchain") == 1,
          f"T3 {name}: a pool job builds from its host's cache (ruling 862), once")
check("needs.unit-tests.result == 'success'" in job_if("coverage"),
      "T3 coverage, which now runs past a skipped toolchain job, still needs the unit-test shards' success")
rc, out, err, log, _ = run_cache(["pull"], TAR_CONTENT="repo-toolchain:pr-abc sha256:built\n", IMAGE_ID="sha256:built")
check(rc == 0 and not builds(log) and not [l for l in log if l.startswith("curl")],
      f"T3 a consumer loads the run's one build and builds nothing ({rc}, {err})")
rc, out, err, log, iid = run_cache(["pull"], TAR_CONTENT="repo-toolchain:abc sha256:fresh\n", IMAGE_ID="sha256:fresh",
                                   TC_LOCAL="repo-toolchain:abc", IMAGE_FRESH="true", IMAGE_ID_DIR="@TMP@/ids")
check(rc == 0 and iid.get("toolchain.iid") == "sha256:fresh" and not [l for l in log if l.startswith("curl")],
      f"T3 a trusted run takes the run's fresh build and records its id for make -s toolchain-image-id ({rc}, {iid}, {err})")
rc, out, err, log, _ = run_cache(["pull"], TAR_CONTENT="repo-toolchain:pr-abc sha256:other\n", IMAGE_ID="sha256:built")
check(rc != 0 and "not the builder's" in err, f"T3 an image with another id is refused ({rc}, {err})")
rc, out, err, log, _ = run_cache(["pull"], IMAGE_TAR="/nonexistent/img.tar", IMAGE_ID="sha256:built")
check(rc != 0 and not builds(log), "T3 a missing handover fails and never builds")
rc, out, err, log, _ = run_cache(["pull"], STUB_HAVE="abc-main", IMAGE_FRESH="true")
check(rc == 1 and not [l for l in log if l.startswith("docker pull")], "T3 a trusted run never pulls a published image")
rc, out, err, log, _ = run_cache(["save", "toolchain", "/dev/null"], held=[("repo-toolchain:pr-abc", "sha256:built")])
check(rc == 0 and out.strip() == "sha256:built", f"T3 save prints the image id ({rc}, {out!r}, {err})")

# ---- T4 the read path tries main's tag for the content hash -----------------
rc, out, err, log, _ = run_cache(["resolve", "toolchain"], STUB_HAVE="abc-main")
urls = [l for l in log if "/manifests/" in l]
check(rc == 0 and urls and all("/manifests/abc-main" in u for u in urls) and not any("pr-abc-main" in u for u in urls),
      f"T4 a pr-<hash> local tag reads <hash>-main ({rc}, {urls})")
rc, out, err, log, _ = run_cache(["pull"], STUB_HAVE="abc-main")
check(rc == 0 and any(l.startswith("docker tag ghcr.io/org/repo/toolchain@") and l.endswith(" repo-toolchain:pr-abc") for l in log),
      f"T4 the pulled image takes the job's own local tag ({rc}, {log})")
rc, out, err, log, _ = run_cache(["resolve", "toolchain"], STUB_HAVE="abc-main", TC_LOCAL="repo-toolchain:abc")
check(rc == 0 and any("/manifests/abc-main" in l for l in log), "T4 a trusted local tag reads the same <hash>-main")
for event in ("pull_request", "merge_group", "push"):
    rc, out, err, log, _ = run_cache(["resolve", "toolchain"], STUB_HAVE="abc-main", GITHUB_EVENT_NAME=event)
    check(rc == 0, f"T4 a {event} run reads main's tag")

# ---- T5 no pull request or merge_group run pushes ---------------------------
for event, ref in (("pull_request", "refs/pull/7/merge"), ("pull_request_target", "refs/heads/main"),
                   ("merge_group", "refs/heads/gh-readonly-queue/main/pr-7"), ("schedule", "refs/heads/main"),
                   ("push", "refs/heads/feature")):
    rc, out, err, log, _ = run_cache(["publish"], GITHUB_EVENT_NAME=event, GITHUB_REF=ref)
    check(rc != 0 and not [l for l in log if l.startswith("docker push") or l.startswith("docker login")],
          f"T5 publish refuses a {event} on {ref}")
rc, out, err, log, _ = run_cache(["publish", "it"], GITHUB_EVENT_NAME="push", GITHUB_REF="refs/heads/main",
                                 held=[("repo-ci-it:pr-def", "sha256:it")])
check(rc != 0 and not [l for l in log if l.startswith("docker push") or l.startswith("docker login")],
      "T5 the integration image is never published")
rc, out, err, log, _ = run_cache(["resolve", "it"])
check(rc != 0 and not [l for l in log if l.startswith("curl")], "T5 the integration image is never looked up")
code = "\n".join(l for l in TEXT.splitlines() if not l.lstrip().startswith("#"))
check("packages: write" not in code, "T5 ci.yml holds no packages: write")
tperm = re.search(r"    permissions:\n((?:      .*\n)+)", tc)
check(tperm is not None and "packages" not in tperm.group(1), "T5 the toolchain job has no packages permission")

# ---- T6 the integration family ----------------------------------------------
ii = job_block("integration-image")
check(ii.count("make docker-build-it ") == 1 and "scripts/ci-image-cache.sh save it" in ii
      and "apk_index_sum: ${{ steps.apk.outputs.sum }}" in ii and "apt_index_sum: ${{ steps.apt.outputs.sum }}" in ii
      and "id: ${{ steps.save.outputs.id }}" in ii and "artifact: ${{ steps.save.outputs.artifact }}" in ii,
      "T6 integration-image builds once and hands the image, its id and its package index sums over")
check(job_needs("integration-image") == ["preflight"], "T6 integration-image needs only preflight (FROM base, not the toolchain)")
iif = job_if("integration-image")
# v1.85.2: integration's if: ends with its status terms (S1), which
# integration-image, needing only preflight, does not carry.
STATUS_TERMS = " && !can" + "celled() && needs.preflight.result == 'success' && needs.integration-image.result == 'success'"
integ_if = job_if("integration").strip()
check(integ_if.endswith(STATUS_TERMS), "T6 integration carries the v1.85.2 status terms")
integ_if = integ_if[:-len(STATUS_TERMS)] if integ_if.endswith(STATUS_TERMS) else integ_if
check(integ_if != "" and ("(" + integ_if + ")") in iif and "github.event_name == 'workflow_dispatch'" in iif,
      "T6 integration-image runs wherever Integration runs, and on a dispatch (Soak)")
for name in ("integration", "soak"):
    b = job_block(name)
    check(job_needs(name) == ["preflight", "integration-image"], f"T6 {name} needs preflight and integration-image: {job_needs(name)}")
    take = step_script(b, "Take the run's integration image (v1.85.0)")
    check("scripts/ci-image-cache.sh pull it" in take and "make -s it-image-id" in take, f"T6 {name} takes the run's image and runs it by id")
    check("APK_SUM: ${{ needs.integration-image.outputs.apk_index_sum }}" in b
          and "APT_SUM: ${{ needs.integration-image.outputs.apt_index_sum }}" in b
          and "apk-index-sum.sh" not in b and "apt-index-sum.sh" not in b,
          f"T6 {name} names the image with the producer's package index sums")
    check("name: ${{ needs.integration-image.outputs.artifact }}" in b and "IMAGE_ID: ${{ needs.integration-image.outputs.id }}" in b,
          f"T6 {name} downloads the run's one build")
    m = re.search(r"\n      - name: Build the integration image\n        if: \$\{\{ (.*?) \}\}", b)
    check(m is not None and "steps.itake.outputs.hit != 'true'" in m.group(1), f"T6 {name} builds only when it took no image")
    script = step_script(b, "Build the integration image")
    rc, out, log = run_step(script, HANDED_OVER="integration-image-1", RUNNER_ENVIRONMENT="github-hosted")
    check(rc != 0 and "BUILD" not in log and "no job builds a second copy" in out,
          f"T6 {name}: a hosted job that could not take the handed-over image fails and builds nothing")
    rc, out, log = run_step(script, HANDED_OVER="", RUNNER_ENVIRONMENT="self-hosted")
    check(rc == 0 and log.count("BUILD docker-build-it") == 1, f"T6 {name}: a pool job builds on its host, once")
check("make docker-build-it" not in step(job_block("integration"), "Take the run's integration image (v1.85.0)"),
      "T6 the take step builds nothing")
rc, out, err, log, iid = run_cache(["pull", "it"], TAR_CONTENT="repo-ci-it:pr-def sha256:itb\n", IMAGE_ID="sha256:itb",
                                   IMAGE_ID_DIR="@TMP@/ids")
check(rc == 0 and not builds(log) and iid.get("it.iid") == "sha256:itb", "T6 integration loads the run's one integration build")
rc, out, err, log, _ = run_cache(["pull", "it"], TAR_CONTENT="repo-ci-it:pr-def sha256:other\n", IMAGE_ID="sha256:itb")
check(rc != 0 and "not the builder's" in err, "T6 an integration image with another id is refused")
rc, out, err, log, _ = run_cache(["pull", "it"])
check(rc == 1 and not [l for l in log if l.startswith("curl") or l.startswith("docker pull")],
      "T6 with no handover the integration image is built on the host, never pulled")

# ---- T7 CI Gate requires every job ------------------------------------------
gate = job_block("ci-gate")
gneeds = job_needs("ci-gate")
want = [j for j in jobs() if j not in ("ci-gate", "failure-issue", "queue-sweep")]   # v1.86.0: the queue sweep judges no tree
check(sorted(gneeds) == sorted(want), f"T7 CI Gate needs every job: {sorted(set(want) ^ set(gneeds))}")
for n in gneeds:
    check(re.search(r'\n          check ' + re.escape(n) + r' +"\$\{\{ needs\.' + re.escape(n) + r'\.result \}\}"', gate) is not None,
          f"T7 CI Gate checks {n}")
check(sorted(job_needs("failure-issue")) == sorted(j for j in jobs() if j != "failure-issue"),
      "T7 failure-issue needs every job")
GATE = step_script(gate, "Fail closed on any non-success")


def run_gate(results, event="pull_request", **kw):
    s = re.sub(r"\$\{\{ needs\.([\w-]+)\.result \}\}", lambda m: results.get(m.group(1), "success"), GATE)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "FULL_TIER": "true", "DISPATCH": "false",
           "DRAFT": "false", "PROOF": "", "DOCS_ONLY": "false", "INTEGRATION_SEL": "true", "CODE_SEL": "true",
           "PUSH_MAIN": "false", "DIFF_EVENT": "true" if event in ("pull_request", "merge_group") else "false",
           "QUEUE": "true" if event == "merge_group" else "false", "MQ_SKIP": "", "MQ_PROOF": "",
           "GO_SEL": "true",
           "TOOLCHAIN_HIT": "true", "RUNNER_DOCKER": '"ubuntu-latest"', "SERVER_URL": "https://github.com"}
    env.update(kw)
    r = subprocess.run(["bash", "-e", "-c", s], env=env, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


base = {"soak": "skipped"}
rc, log = run_gate(dict(base, toolchain="skipped"), "merge_group")
check(rc == 0 and "SKIP toolchain" in log, f"T7 a skipped toolchain job (a hit) passes ({log})")
rc, log = run_gate(dict(base, toolchain="failure"), "merge_group")
check(rc != 0 and "FAIL toolchain (failure)" in log, "T7 a failed toolchain job fails the gate")
rc, log = run_gate(dict(base, **{"integration-image": "skipped"}), "merge_group")
check(rc != 0 and "FAIL integration-image (skipped)" in log, "T7 a skipped integration-image job fails a full-tier run")
rc, log = run_gate(dict(base, **{"integration-image": "failure", "integration": "skipped"}), "merge_group")
check(rc != 0 and "FAIL integration-image (failure)" in log and "FAIL integration (skipped)" in log,
      "T7 a failed integration-image job fails the gate, and so do the shards it skipped")
rc, log = run_gate(dict(base, **{"integration-image": "skipped", "integration": "skipped"}), FULL_TIER="false")
check(rc == 0 and "SKIP integration-image (full tier not selected)" in log, "T7 a pull request off the full tier skips it and passes")

# ---- T8 a required job that skipped fails CI Gate (v1.85.2) -----------------
for event, kw in (("merge_group", {}), ("pull_request", {}), ("push", {"DIFF_EVENT": "false"})):
    rc, log = run_gate(dict(base, integration="skipped"), event, **kw)
    check(rc != 0 and "FAIL integration (skipped)" in log, f"T8 a skipped integration job fails a full-tier {event} run")
rc, log = run_gate(dict(base, integration="skipped"), "pull_request", FULL_TIER="false")
check(rc == 0 and "SKIP integration (full tier not selected)" in log, "T8 integration may skip where the full tier is not selected")
MISS = {"TOOLCHAIN_HIT": "false"}
rc, log = run_gate(dict(base, toolchain="skipped"), "pull_request", **MISS)
check(rc != 0 and "FAIL toolchain (skipped)" in log, "T8 a toolchain job skipped on a hosted registry miss fails")
rc, log = run_gate(dict(base, toolchain="skipped"), "pull_request", RUNNER_DOCKER='["self-hosted","bigdisk-docker"]', **MISS)
check(rc == 0 and "SKIP toolchain" in log, "T8 a toolchain skip on a pool run passes")
rc, log = run_gate(dict(base, toolchain="skipped"), "pull_request", SERVER_URL="https://forge.example", **MISS)
check(rc == 0 and "SKIP toolchain" in log, "T8 a toolchain skip off github.com passes")
PROVEN = {j: "skipped" for j in CONSUMERS}
rc, log = run_gate(dict(base, toolchain="skipped", **PROVEN), "merge_group",
                   MQ_SKIP="," + ",".join(CONSUMERS) + ",", MQ_PROOF="42", **MISS)
check(rc == 0 and "SKIP toolchain" in log, "T8 a toolchain skip on a queue run that proved every consumer passes")
rc, log = run_gate(dict(base, toolchain="skipped", lint="skipped"), "merge_group", MQ_SKIP=",lint,", MQ_PROOF="42", **MISS)
check(rc != 0 and "FAIL toolchain (skipped)" in log, "T8 a toolchain skip on a queue run with an unproven consumer fails")
for k, v in (("TOOLCHAIN_HIT", "needs.preflight.outputs.toolchain_hit"), ("RUNNER_DOCKER", "needs.preflight.outputs.runner_docker"),
             ("SERVER_URL", "github.server_url")):
    check(f"\n          {k}: ${{{{ {v} }}}}\n" in gate, f"T8 CI Gate's step reads {k} from {v}")
check("for j in " + " ".join(CONSUMERS) + "; do" in gate, "T8 the once rule lists every consumer, as the toolchain job's if: does")

# ---- S1 a status function names every need (v1.85.2) -----------------------
AGGREGATORS = ("ci-gate", "failure-issue")
for name in jobs():
    i = job_if(name)
    if name in AGGREGATORS or not ("!can" + "celled()" in i or "always()" in i):
        continue
    needs = job_needs(name)
    needs = needs if isinstance(needs, list) else [needs] if needs else []
    for n in needs:
        ok = f"needs.{n}.result == 'success'" in i or (n == "toolchain" and "contains(fromJSON('[\"success\",\"skipped\"]'), needs.toolchain.result)" in i)
        check(ok, f"S1 {name}: its status function needs an explicit result term for {n}")

# S2: Actions' implicit success() reads every job up the needs chain.
STATUS_FN = re.compile(r"\b(always|success|failure|can" + r"celled)\(\)")


def ancestors(name, seen=None):
    seen = set() if seen is None else seen
    needs = job_needs(name)
    for n in (needs if isinstance(needs, list) else [needs] if needs else []):
        if n not in seen:
            seen.add(n)
            ancestors(n, seen)
    return seen


for name in jobs():
    if name in AGGREGATORS or name == "toolchain" or STATUS_FN.search(job_if(name)):
        continue
    check("toolchain" not in ancestors(name), f"S2 {name} has the toolchain job up its needs chain and no status function")

# ---- C1 not applicable --------------------------------------------------------
check("actions/cache" not in TEXT and "GO_CACHE_JOB" not in TEXT,
      "C1 no Go job here: no hosted Go cache, and no job saves an Actions cache")

# ---- C2 trust classes -------------------------------------------------------
CLASS = "CI_CACHE_CLASS: ${{ github.event_name == 'push' && 'main' || github.event_name == 'merge_group' && 'mq' || 'pr' }}"
for name in CONSUMERS:
    check(CLASS in job_block(name), f"C2 {name} takes the three-class CI_CACHE_CLASS")
check(code.count("CI_CACHE_CLASS: ") == code.count(CLASS), "C2 no job keeps the two-class expression")
check(CLASS.index("'main'") < CLASS.index("merge_group") < CLASS.index("'mq'") < CLASS.index("'pr'"),
      "C2 push is main, merge_group is mq, every other event pr")
DOCKER_RUN = r"""#!/bin/bash
echo "docker $*" >> "$STUB_DIR/log"
case "$1" in cp) cat >/dev/null ;; esac
exit 0
"""


def run_intc(network="none", **kw):
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "bin"))
        os.makedirs(os.path.join(d, "src"))
        with open(os.path.join(d, "bin", "docker"), "w") as f:
            f.write(DOCKER_RUN)
        os.chmod(os.path.join(d, "bin", "docker"), 0o755)
        env = {"PATH": os.path.join(d, "bin") + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"), "STUB_DIR": d,
               "CI_STACK_PREFIX": "r-ci-", "IN_IMAGE_NETWORK": network, "IN_IMAGE_CPUS": "2", "CI_CGROUP_PARENT": ""}
        env.update(kw)
        r = subprocess.run(["bash", INTC, "img:1", "true"], cwd=os.path.join(d, "src"), env=env, capture_output=True, text=True)
        log = open(os.path.join(d, "log")).read().splitlines() if os.path.exists(os.path.join(d, "log")) else []
        return r.returncode, log, r.stderr


for klass in ("main", "mq", "pr"):
    rc, log, err = run_intc("bridge", CI_CACHE_CLASS=klass)
    mounts = " ".join(l for l in log if l.startswith("docker run") or l.startswith("docker create"))
    vols = re.findall(r"-v (r-ci-cache-[a-z]+-[a-z]+):(\S+)", mounts)
    writable = {v for v, t in vols if not t.endswith(":ro")}
    readonly = {v for v, t in vols if t.endswith(":ro")}
    check(rc == 0 and writable and all(v.startswith(f"r-ci-cache-{klass}-") for v in writable),
          f"C2 a {klass} stage writes only its own class's volumes: {sorted(writable)} ({err})")
    if klass == "main":
        check(not readonly, "C2 a main stage mounts no other class")
    else:
        check(readonly and all(v.startswith("r-ci-cache-main-") for v in readonly),
              f"C2 a {klass} stage reads main's volumes read-only, never another class: {sorted(readonly)}")
    check(not any("r-ci-cache-pr-" in v for v, _ in vols) or klass == "pr", f"C2 a {klass} stage never mounts a pr volume")
rc, log, err = run_intc(CI_CACHE_CLASS="other")
check(rc != 0, "C2 an unknown class is refused")
rc, log, err = run_intc("bridge", CI_CACHE_CLASS="mq", CI_CACHE="off")
check(rc == 0 and not [l for l in log if "r-ci-cache-" in l], "C2 CI_CACHE off (every job here) mounts no cache volume")

# ---- C3 the local-tag shortcut ----------------------------------------------
HELD = [("repo-toolchain:pr-abc", "sha256:pr-built")]
rc, out, err, log, _ = run_cache(["pull"], held=HELD, CI_CACHE_CLASS="pr")
check(rc == 0 and not [l for l in log if l.startswith("docker pull") or l.startswith("curl")], "C3 a pr job uses a held tag")
for klass in ("mq", "main"):
    rc, out, err, log, _ = run_cache(["pull"], held=HELD, CI_CACHE_CLASS=klass)
    check(rc == 1 and "does not use it" in out and not [l for l in log if l.startswith("docker image rm")],
          f"C3 a {klass} job does not use a held tag main did not publish, never untags it (another job may run it), and builds ({rc}, {log})")
    rc, out, err, log, _ = run_cache(["pull"], held=HELD, CI_CACHE_CLASS=klass, STUB_HAVE="abc-main")
    check(rc == 0 and f"docker pull -q ghcr.io/org/repo/toolchain@{DIGEST}" in log and "not main's build" in out,
          f"C3 a {klass} job replaces a held tag with main's digest ({rc}, {out})")
rc, out, err, log, _ = run_cache(["pull"], held=HELD, GITHUB_EVENT_NAME="merge_group")
check(rc == 1 and "a mq job does not use it" in out and "docker image rm repo-toolchain:pr-abc" not in log, "C3 with no class set, a merge_group run is mq")
rc, out, err, log, _ = run_cache(["pull", "it"], held=[("repo-ci-it:pr-def", "sha256:pr-built")], CI_CACHE_CLASS="mq")
check(rc == 1 and "does not use it" in out and "docker image rm repo-ci-it:pr-def" not in log, "C3 the integration family follows the same rule")
rc, out, err, log, _ = run_cache(["pull", "it"], held=[("repo-ci-it:pr-def", "sha256:pr-built")], CI_CACHE_CLASS="pr")
check(rc == 0 and "docker image rm repo-ci-it:pr-def" not in log, "C3 a pr job uses a held integration tag")

# ---- C4 not applicable --------------------------------------------------------
check("Scope the host caches by trust class" not in TEXT and "CI_HOST_CACHE" not in TEXT,
      "C4 no Go job here: no pool Go cache to scope")

print(f"ci-v185-tests: {len(FAILS)} failure(s)")
sys.exit(1 if FAILS else 0)
