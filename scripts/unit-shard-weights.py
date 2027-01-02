#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Measured weights for the JVM unit suite's shards.

app/build.gradle.kts splits testDebugUnitTest with -PtestShards=<n>
-PtestShard=<i>. It reads scripts/testdata/unit-shard-weights.tsv (one line per
top-level test class: the class name, a tab, the seconds it took), sorts the
classes by weight, heaviest first (ties by name), and gives each to the shard
whose predicted seconds with it are least (ties to the lowest shard number).
A shard's predicted seconds are its slowest test JVM's: Gradle deals a
shard's classes, in name order, to the build's testForks JVMs in turn. A
class the file does not name keeps the hash assignment: Math.floorMod(<top-level class path>.hashCode(), n), so a new test still runs
in exactly one shard.

With --results, this script writes the weight file from the JUnit XML a full
`make test` leaves in app/build/test-results/testDebugUnitTest, summing each
nested class into its top-level class (`make unit-shard-weights`). Repeat
--results to combine copies of that directory from one run of every shard:
times taken inside the shards' own test JVMs predict the shards best. Either way
it then prints, for the Makefile's TEST_SHARDS (or --shards), each shard's
summed and predicted seconds under the weights and under the hash alone, and
the slowest shard's predicted seconds over the fastest's.

Usage: python3 -I scripts/unit-shard-weights.py [--results DIR] [--weights FILE]
       [--shards N] [--list]
"""
import argparse
import glob
import os
import re
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WEIGHTS = os.path.join(ROOT, "scripts/testdata/unit-shard-weights.tsv")
HEADER = """\
# Seconds each top-level JVM unit test class took in one full testDebugUnitTest
# run, or in one run of every shard (nested classes summed into their top-level
# class). app/build.gradle.kts assigns the unit test shards from it; a class
# missing here keeps the hash assignment. Regenerate after a full `make test`
# with `make unit-shard-weights`. A class whose time swings with machine load
# is weighed at its time on a busy machine, so its shard is not the slow one
# there: check those by hand after regenerating.
"""


def java_hash(s):
    """Java's String.hashCode: 31-polynomial over UTF-16 code units, 32-bit signed."""
    h = 0
    data = s.encode("utf-16-be")
    for i in range(0, len(data), 2):
        h = (31 * h + ((data[i] << 8) | data[i + 1])) & 0xFFFFFFFF
    return h - (1 << 32) if h >= (1 << 31) else h


def hash_shard(path, n):
    """The hash assignment of a top-level class path (pkg/with/slashes/Name)."""
    return java_hash(path) % n  # Python's % on ints is a floor modulus, as Math.floorMod is.


def build_forks(root=ROOT):
    """testForks from app/build.gradle.kts: the test JVMs per shard."""
    with open(os.path.join(root, "app/build.gradle.kts"), encoding="utf-8") as f:
        m = re.search(r"^val testForks = ([0-9]+)$", f.read(), re.M)
    if not m:
        raise ValueError("no `val testForks = <n>` in app/build.gradle.kts")
    return int(m.group(1))


def read_weights(path):
    """{top-level class path (slashes): seconds} from the weight file; raises ValueError on a bad line."""
    weights = {}
    with open(path, encoding="utf-8") as f:
        for no, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 2 or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", parts[0]) \
                    or not re.fullmatch(r"[0-9]+(\.[0-9]+)?", parts[1]):
                raise ValueError(f"{path}:{no}: want <class name><TAB><seconds>: {line!r}")
            key = parts[0].replace(".", "/")
            if key in weights:
                raise ValueError(f"{path}:{no}: {parts[0]} is named twice")
            weights[key] = float(parts[1])
    return weights


def predicted(members, forks):
    """A shard's predicted seconds: its slowest test JVM's, with its classes
    ({class path: seconds}) dealt to the forks in name order, as Gradle deals them."""
    loads = [0.0] * forks
    for k, (_, seconds) in enumerate(sorted(members.items())):
        loads[k % forks] += seconds
    return max(loads)


def assign(weights, n, forks):
    """The build's assignment: {class path: shard} for every weighted class."""
    members = [{} for _ in range(n)]
    out = {}
    for name, seconds in sorted(weights.items(), key=lambda kv: (-kv[1], kv[0])):
        lightest = min(range(n), key=lambda i: (predicted({**members[i], name: seconds}, forks), i))
        members[lightest][name] = seconds
        out[name] = lightest
    return out


def shard_of(path, assigned, n):
    """The shard a top-level class path runs in, as app/build.gradle.kts decides it."""
    return assigned.get(path, hash_shard(path, n)) if n > 1 else 0


def weights_from_results(dirs):
    """{top-level class name (dots): seconds} summed over the testsuites in each dir's *.xml."""
    totals = {}
    files = sorted(f for d in dirs for f in glob.glob(os.path.join(d, "*.xml")))
    for path in files:
        root = ET.parse(path).getroot()
        suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
        for suite in suites:
            top = suite.get("name", "").split("$", 1)[0]
            if top:
                totals[top] = totals.get(top, 0.0) + float(suite.get("time", "0") or 0)
    return files, totals


def write_weights(path, totals):
    with open(path, "w", encoding="utf-8") as f:
        f.write(HEADER)
        for name in sorted(totals):
            f.write(f"{name}\t{totals[name]:.3f}\n")


def make_var(name):
    with open(os.path.join(ROOT, "Makefile"), encoding="utf-8") as f:
        m = re.search(rf"^{name}\s*\?=\s*([0-9]+)\s*$", f.read(), re.M)
    return int(m.group(1)) if m else None


def shard_seconds(weights, shard_fn, n, forks):
    """Per shard: (summed seconds, predicted seconds)."""
    members = [{} for _ in range(n)]
    for name, seconds in weights.items():
        members[shard_fn(name)][name] = seconds
    return [(sum(m.values()), predicted(m, forks)) for m in members]


def report(label, rows):
    for i, (summed, pred) in enumerate(rows):
        print(f"{label}: shard {i}: {summed:8.1f}s summed, {pred:7.1f}s predicted")
    preds = [p for _, p in rows]
    fastest, slowest = min(preds), max(preds)
    spread = (slowest - fastest) / fastest * 100 if fastest else float("inf")
    print(f"{label}: predicted slowest {slowest:.1f}s, fastest {fastest:.1f}s, slowest {spread:.1f}% over fastest")
    return spread


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--results", action="append",
                    help="write the weight file from this directory's JUnit XML first; repeat it to "
                         "combine one run of each shard")
    ap.add_argument("--weights", default=WEIGHTS, help="the weight file (default: %(default)s)")
    ap.add_argument("--shards", type=int, help="shard count to predict (default: TEST_SHARDS in the Makefile)")
    ap.add_argument("--list", action="store_true", help="print each shard's classes and seconds")
    args = ap.parse_args()

    if args.results:
        files, totals = weights_from_results(args.results)
        if not totals:
            sys.exit(f"no testsuite in {', '.join(args.results)}: run a full `make test` first")
        write_weights(args.weights, totals)
        print(f"wrote {len(totals)} classes, {sum(totals.values()):.1f}s, from {len(files)} reports to {args.weights}")

    n = args.shards if args.shards is not None else make_var("TEST_SHARDS")
    if not isinstance(n, int) or n < 1:
        sys.exit(f"bad shard count: {n}")
    try:
        forks = build_forks()
        weights = read_weights(args.weights)
    except (OSError, ValueError) as e:
        sys.exit(str(e))
    if not weights:
        sys.exit(f"{args.weights} weighs no class")
    assigned = assign(weights, n, forks)
    print(f"{len(weights)} classes, {sum(weights.values()):.1f}s over {n} shards of {forks} test JVMs; "
          f"heaviest class {max(weights.values()):.1f}s")
    report("hash", shard_seconds(weights, lambda c: hash_shard(c, n), n, forks))
    report("weights", shard_seconds(weights, lambda c: shard_of(c, assigned, n), n, forks))
    if args.list:
        for i in range(n):
            print(f"shard {i}:")
            for name in sorted((c for c in weights if shard_of(c, assigned, n) == i), key=lambda c: -weights[c]):
                print(f"    {weights[name]:9.3f}  {name}")


if __name__ == "__main__":
    main()
