# SPDX-License-Identifier: AGPL-3.0-only
"""code-review-claude-template v1.1.1 (Tenant Agent order 2026-12-08 05:14Z):
every run block is shellcheck clean.

v1.1.0 had seven `A && B || C` lines (SC2015): the three input checks,
the base check, the multi-line input check, the two GET retry lines and
the review-filed check. A
repository whose lint gate runs actionlint with shellcheck went red on them
(xkey-android #536). v1.1.1 writes them as if/then. This suite keeps it so:

  S1  line 1 is code-review-claude-template v1.1.1 or later.
  S2  every `run: |` block, its `${{ }}` expressions replaced by a variable,
      passes `shellcheck -s bash` with no finding.
  S3  no logical line of a run block has `&&` followed by `||` outside
      `[[ ]]`: a shellcheck build that does not report SC2015 still fails.
  S4  fixtures: the template with one v1.1.0 line put back fails S3, and so
      does a plain `[ -n "$x" ] && echo y || echo z`; the if/then form
      passes.

Run: python3 -I software/templates/github-actions/testdata/code-review-claude-v111-tests.py [workflow.yml]
With a path, S2 and S3 run against that file (a repository's copy).
shellcheck must be on PATH (SHELLCHECK names another binary); without it
S2 fails, it does not skip.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(os.path.dirname(HERE), "code-review-claude.yml")
FAILS = []


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def run_blocks(text):
    """(line number, script) for each `run: |` block."""
    lines = text.split("\n")
    out = []
    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)(?:- )?run: \|[-+]?\s*$", lines[i])
        if not m:
            i += 1
            continue
        start = i + 1
        body = []
        indent = None
        j = start
        while j < len(lines):
            ln = lines[j]
            if ln.strip() == "":
                body.append("")
                j += 1
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            if indent is None:
                if ind <= len(m.group(1)):
                    break
                indent = ind
            if ind < indent:
                break
            body.append(ln[indent:])
            j += 1
        out.append((start, "\n".join(body).rstrip("\n") + "\n"))
        i = j
    return out


def unexpr(script):
    """`${{ x }}` becomes a variable, as actionlint does before shellcheck."""
    return re.sub(r"\$\{\{.*?\}\}", "${GHA_EXPR}", script)


def logical_lines(script):
    """Lines joined over a trailing backslash, &&, || or |."""
    out, cur = [], ""
    for ln in script.split("\n"):
        r = ln.rstrip()
        if r.endswith("\\"):
            cur += r[:-1] + " "
            continue
        if r.endswith(("&&", "||", "|")) and not r.lstrip().startswith("#"):
            cur += r + " "
            continue
        out.append(cur + ln)
        cur = ""
    if cur:
        out.append(cur)
    return out


def and_or(script):
    """Logical lines with `&&` then `||` outside `[[ ]]`, comments dropped."""
    bad = []
    for ln in logical_lines(script):
        code = ln.strip()
        if code.startswith("#"):
            continue
        code = re.sub(r"\[\[.*?\]\]", "[[ ]]", code)
        code = re.sub(r"'[^']*'", "''", code)
        code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
        if re.search(r"&&.*\|\|", code):
            bad.append(ln.strip())
    return bad


def shellcheck(script):
    """(returncode, output) of shellcheck -s bash on the script, or None."""
    sc = os.environ.get("SHELLCHECK") or shutil.which("shellcheck")
    if not sc:
        return None
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
        f.write("#!/bin/bash\n" + unexpr(script))
        path = f.name
    try:
        p = subprocess.run([sc, "-s", "bash", "-f", "gcc", path],
                           capture_output=True, text=True, timeout=120)
        return p.returncode, (p.stdout + p.stderr).replace(path, "run")
    finally:
        os.unlink(path)


def lint(path, text, label):
    blocks = run_blocks(text)
    check(len(blocks) > 0, f"{label}: has run blocks ({len(blocks)})")
    for line, script in blocks:
        r = shellcheck(script)
        if r is None:
            check(False, f"S2 {label}: shellcheck is on PATH")
            break
        rc, out = r
        check(rc == 0, f"S2 {label}: the run block at line {line} is shellcheck clean"
              + ("" if rc == 0 else "\n" + out.strip()))
    for line, script in blocks:
        bad = and_or(script)
        check(not bad, f"S3 {label}: the run block at line {line} has no A && B || C"
              + ("" if not bad else ": " + " / ".join(bad)))


def main():
    if len(sys.argv) > 1:
        path = sys.argv[1]
        with open(path) as f:
            lint(path, f.read(), os.path.basename(path))
    else:
        with open(TEMPLATE) as f:
            text = f.read()
        m = re.match(r"# code-review-claude-template: v(\d+)\.(\d+)\.(\d+) ", text)
        check(m is not None and tuple(map(int, m.groups())) >= (1, 1, 1),
              "S1 code-review-claude.yml line 1 is v1.1.1 or later")
        lint(TEMPLATE, text, "code-review-claude.yml")

        old = ('[[ $PR_NUM =~ ^[1-9][0-9]{0,8}$ ]] && [[ $EVENT_SHA =~ ^[0-9a-f]{40}$ ]]'
               ' || die "the inputs name no PR number or head"')
        new = ('if ! [[ $PR_NUM =~ ^[1-9][0-9]{0,8}$ && $EVENT_SHA =~ ^[0-9a-f]{40}$ ]];'
               ' then die "the inputs name no PR number or head"; fi')
        check(new in text, "S4 the template has the if/then input check")
        back = text.replace(new, old, 1)
        check(any(and_or(s) for _, s in run_blocks(back)),
              "S4 the template with the v1.1.0 input check put back fails S3")
        check(bool(and_or('[ -n "$x" ] && echo y || echo z\n')),
              "S4 a plain A && B || C fails S3")
        check(bool(and_or('[ "$1" = GET ] && \\\n  retry=(--retry 3) || :\n')),
              "S4 an A && B || C over a continuation fails S3")
        check(bool(and_or('[ -n "$x" ] &&\n  [ -n "$y" ] ||\n  die z\n')),
              "S4 an A && B || C split after && and || fails S3")
        check(not and_or('if [ -n "$x" ]; then echo y; else echo z; fi\n'
                         'a && b\nc || d\n[[ $a && $b || $c ]] || die x\n'
                         'echo "a && b || c"\n# a && b || c\n'),
              "S4 if/then, && alone, || alone, [[ ]] and quoted text pass S3")
    print(f"\n{len(FAILS)} failed")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
