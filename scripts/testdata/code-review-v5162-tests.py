"""Tests for code-review v5.16.2 (2026-12-05): one switch, REVIEW_GPU, turns
the local model off.

The review-opencode job (pre-review and fallback) runs only when the
repository or organisation variable REVIEW_GPU is `on` or `true`; unset or
any other value is off. Off, a head Codex cannot review gets no approval:
the codex job stays red with an ::error:: annotation. On, v5.16.1 is
unchanged.

  V  line 1 and the header entry
  E  the workflow env REVIEW_GPU is `on` only for `on` or `true`
  G  review-opencode's `if:`: off for a ready labeled PR on both servers when
     REVIEW_GPU is unset, `off` or any other value; on (`on`, `true`) it
     decides as the v5.16.1 condition (the same `if:` without the clause)
  C  the codex job's off path, run under bash: codex_unavailable prints the
     ::error:: annotation and no approval; the posting step's fallback text
     says no approval is filed and names no job reviewing in Codex's place
  N  negative tests: a copy without the REVIEW_GPU clause in review-opencode's
     `if:`, or without the off branch in the codex job, fails G or C

Run: python3 -I scripts/testdata/code-review-v5162-tests.py [code-review.yml]
"""
import importlib.util
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
WORKFLOW = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review.yml"
GH = "https://github.com"
OTHER = "https://forge.example.test"
REPO = "o/r"
CLAUSE = "\n      && (vars.REVIEW_GPU == 'on' || vars.REVIEW_GPU == 'true')"
OFF_VALUES = (None, "off", "", "false", "1", "yes", "enabled")
ON_VALUES = ("on", "true")
FAILS = []


def fatal(msg):
    print(f"FATAL: {msg}")
    sys.exit(2)


def check(ok, what):
    print(f"{'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILS.append(what)


def once(pattern, text, what):
    m = re.findall(pattern, text, re.S)
    if len(m) != 1:
        fatal(f"{what}: {len(m)} matches")
    return m[0]


def job(src, name):
    return once(r"\n  " + re.escape(name) + r":\n(.*?)(?=\n  [a-z][a-z0-9-]*:\n|\Z)", src, f"the job '{name}'")


def block(text, k):
    m = re.search(r"\n    " + k + r": >-\n((?:      [^\n]*\n?)+)", "\n" + text)
    return " ".join(l.strip() for l in m.group(1).splitlines() if l.strip()) if m else ""


def dedent(body, pad):
    return "\n".join(l[pad:] if l.startswith(" " * pad) else l for l in body.split("\n"))


def load_ev():
    spec = importlib.util.spec_from_file_location("code_review_v5130", HERE / "code-review-v5130-tests.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.load_ev(WORKFLOW)


def bash(script, env):
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    e.update(env)
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60, env=e)
    return r.returncode, r.stdout + r.stderr


def ctx(gpu, server=GH, result="success", agent="codex", ran="true", unavailable="false",
        action="labeled", label="code-review"):
    pr = {"number": 7, "state": "open", "draft": False,
          "labels": [{"name": "code-review"}, {"name": "task:ready"}],
          "head": {"repo": {"full_name": REPO}, "sha": "a" * 40}, "base": {"ref": "main"}}
    event = {"action": action, "pull_request": pr}
    if label is not None:
        event["label"] = {"name": label}
    return {"github": {"server_url": server, "repository": REPO, "event": event},
            "vars": {} if gpu is None else {"REVIEW_GPU": gpu},
            "needs": {"review": {"result": result, "outputs": {
                "agent": agent, "model": "m", "codex_ran": ran, "codex_unavailable": unavailable, "round": "1"}}}}


# (what, ctx keyword arguments) for a ready labeled PR; the first three run in v5.16.1.
CASES = (
    ("the pre-review after a codex review", {}),
    ("a head routed agent:opencode", {"agent": "opencode", "ran": "false"}),
    ("a red codex job that ran Codex", {"result": "failure"}),
    ("the fallback: a red codex job with Codex unavailable", {"result": "failure", "ran": "false", "unavailable": "true"}),
    ("a red codex job that never ran Codex", {"result": "failure", "ran": "false"}),
)


def runs(ev, cond, c):
    return ev["truthy"](ev["evaluate"](cond, c, True)[0])


# --- V ---------------------------------------------------------------------

def section_v(src):
    check(re.match(r"# code-review-template: v5\.(16\.([2-9]|\d\d+)|(1[7-9]|[2-9]\d)\.\d+) --", src) is not None,
          "V1 line 1 is v5.16.2 or later")
    head = src.split("\njobs:\n", 1)[0]
    check("\n# v5.16.2 (2026-12-05" in head and "code-review-v5162-tests.py" in head,
          "V2 the header has the v5.16.2 entry and names this suite")


# --- E ---------------------------------------------------------------------

def section_e(ev, src):
    head = src.split("\njobs:\n", 1)[0]
    expr = once(r"\n  REVIEW_GPU: (\$\{\{[^\n]*\}\})\n", head, "the workflow env REVIEW_GPU")
    for gpu in OFF_VALUES + ON_VALUES:
        got = ev["evaluate"](expr, ctx(gpu), True)[0]
        want = "on" if gpu in ON_VALUES else "off"
        check(got == want, f"E env REVIEW_GPU with the variable {gpu!r} is {want!r} (got {got!r})")


# --- G ---------------------------------------------------------------------

def gate_problems(ev, src):
    cond = block(job(src, "review-opencode"), "if")
    if not cond:
        return ["review-opencode has no folded if:"]
    base = cond.replace(" && (vars.REVIEW_GPU == 'on' || vars.REVIEW_GPU == 'true')", "")
    bad = []
    for server in (GH, OTHER):
        for what, kw in CASES:
            for gpu in OFF_VALUES:
                if runs(ev, cond, ctx(gpu, server, **kw)):
                    bad.append(f"{server} {what}: runs with REVIEW_GPU={gpu!r}")
            for gpu in ON_VALUES:
                got, want = runs(ev, cond, ctx(gpu, server, **kw)), runs(ev, base, ctx(gpu, server, **kw))
                if got != want:
                    bad.append(f"{server} {what}: REVIEW_GPU={gpu!r} runs={got}, v5.16.1 runs={want}")
        for gpu in ON_VALUES:
            for what, kw in CASES[:3]:
                if not runs(ev, cond, ctx(gpu, server, **kw)):
                    bad.append(f"{server} {what}: does not run with REVIEW_GPU={gpu!r}")
    for gpu in ON_VALUES:
        if not runs(ev, cond, ctx(gpu, GH, **CASES[3][1])):
            bad.append(f"the GitHub fallback does not run with REVIEW_GPU={gpu!r}")
    return bad


def section_g(ev, src):
    bad = gate_problems(ev, src)
    check(not bad, f"G review-opencode runs only with REVIEW_GPU on or true, then as in v5.16.1, "
                   f"on GitHub and on another server ({len(bad)} bad: {bad[:3]})")


# --- C ---------------------------------------------------------------------

def codex_problems(src):
    rv = job(src, "review")
    bad = []
    fn = once(r"\n(          codex_unavailable\(\) \{.*?\n          \}\n)", "\n" + rv, "the function codex_unavailable")
    fn = dedent(fn, 10)
    for gpu, want_error in ((None, True), ("off", True), ("on", False)):
        with tempfile.TemporaryDirectory() as d:
            env = {"WORK": d, "GITHUB_OUTPUT": f"{d}/out", "EVENT_SHA": "a" * 40}
            if gpu is not None:
                env["REVIEW_GPU"] = gpu
            rc, out = bash(fn + "\ncodex_unavailable 'usage limit'\necho DONE\n", env)
            outputs = pathlib.Path(d, "out").read_text() if pathlib.Path(d, "out").exists() else ""
            if rc != 0 or "DONE" not in out or "unavailable=true" not in outputs:
                bad.append(f"codex_unavailable REVIEW_GPU={gpu!r}: rc={rc} out={out!r}")
                continue
            if want_error:
                if not ("::error::Codex is unavailable" in out and "no approval is filed" in out
                        and "in its place" not in out and "skip=reviewed" not in outputs):
                    bad.append(f"codex_unavailable REVIEW_GPU={gpu!r}: no error annotation or an approval path ({out!r})")
            elif "::warning::Codex is unavailable" not in out or "in its place" not in out:
                bad.append(f"codex_unavailable REVIEW_GPU=on: not the v5.16.1 warning ({out!r})")
    post = once(r"\n(          fallback=\"\"\n.*?\n          fi\n)", "\n" + rv, "the posting step's fallback block")
    post = dedent(post, 10)
    for gpu, forge, want in ((None, "github", "off"), ("off", "other", "off"), ("on", "github", "place"),
                             ("on", "other", "")):
        with tempfile.TemporaryDirectory() as d:
            pathlib.Path(d, "codex-unavailable").write_text("usage limit\n")
            env = {"WORK": d, "FORGE": forge}
            if gpu is not None:
                env["REVIEW_GPU"] = gpu
            rc, out = bash(post + "\nprintf 'FALLBACK=%s\\n' \"$fallback\"\n", env)
            fb = out.split("FALLBACK=", 1)[1] if "FALLBACK=" in out else None
            if rc != 0 or fb is None:
                bad.append(f"fallback block REVIEW_GPU={gpu!r} FORGE={forge}: rc={rc} out={out!r}")
            elif want == "off" and not ("::error::Code Review (codex)" in out and "no approval is filed" in fb
                                        and "in its place" not in fb):
                bad.append(f"fallback block REVIEW_GPU={gpu!r} FORGE={forge}: not the off text ({fb!r})")
            elif want == "place" and ("in its place" not in fb or "no approval is filed" in fb):
                bad.append(f"fallback block REVIEW_GPU=on on GitHub: not the v5.16.1 text ({fb!r})")
            elif want == "" and fb.strip():
                bad.append(f"fallback block REVIEW_GPU=on FORGE=other: text {fb!r}")
    return bad


def section_c(src):
    bad = codex_problems(src)
    check(not bad, f"C the codex job's off path prints the ::error:: annotation and files no approval; "
                   f"on, it is unchanged ({len(bad)} bad: {bad[:2]})")


# --- N ---------------------------------------------------------------------

def section_n(ev, src):
    if CLAUSE not in job(src, "review-opencode"):
        fatal("the REVIEW_GPU clause is not in review-opencode's if: as one line")
    no_clause = src.replace(CLAUSE, "", 1)
    check(bool(gate_problems(ev, no_clause)), "N1 removing the REVIEW_GPU clause from review-opencode's if: fails G")
    off = ('              echo "::error::Codex is unavailable: $1. The GPU review is off (REVIEW_GPU)')
    i = src.find(off)
    if i < 0:
        fatal("the codex_unavailable off branch is not found")
    j = src.find("\n", i)
    no_off = src[:i] + '              echo "::warning::Codex is unavailable: $1. The review-opencode job reviews this head in its place (v5.15.0)."' + src[j:]
    check(bool(codex_problems(no_off)), "N2 a codex_unavailable off branch that names a job in Codex's place fails C")
    gate = "[ -s \"$WORK/codex-unavailable\" ] && [ \"${REVIEW_GPU:-off}\" != on ]"
    if gate not in src:
        fatal("the posting step's off condition is not found")
    no_post = src.replace(gate, "false", 1)
    check(bool(codex_problems(no_post)), "N3 a posting step without the off branch fails C")


def main():
    if not WORKFLOW.is_file():
        fatal(f"no workflow at {WORKFLOW}")
    for tool in ("bash", "head"):
        if subprocess.run(["sh", "-c", f"command -v {tool}"], capture_output=True).returncode != 0:
            fatal(f"{tool} is not on PATH")
    src = WORKFLOW.read_text()
    ev = load_ev()
    section_v(src)
    section_e(ev, src)
    section_g(ev, src)
    section_c(src)
    section_n(ev, src)
    print(f"{'ALL PASS (code-review v5.16.2)' if not FAILS else f'{len(FAILS)} FAILED'}")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
