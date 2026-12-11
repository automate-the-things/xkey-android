#!/usr/bin/env python3
"""Measured weights for the JVM unit suite's shards.

app/build.gradle.kts splits testDebugUnitTest with -PtestShards=<n>
-PtestShard=<i>. It reads scripts/testdata/unit-shard-weights.tsv (one line per
top-level test class: the class name, a tab, the seconds it took), sorts the
classes by weight, heaviest first (ties by name), and gives each to the shard
with the least weight so far (ties to the lowest shard number). A class the
file does not name keeps the hash assignment: Math.floorMod(<top-level class
path>.hashCode(), n), so a new test still runs in exactly one shard.

With --results, this script writes the weight file from the JUnit XML a full
`make test` leaves in app/build/test-results/testDebugUnitTest, summing each
nested class into its top-level class (`make unit-shard-weights`). Either way
it then prints, for the Makefile's TEST_SHARDS (or --shards), each shard's
predicted seconds under the weights and under the hash alone, and the slowest
shard's distance from the fastest.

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
# run (nested classes summed into their top-level class). app/build.gradle.kts
# assigns the unit test shards from it; a class missing here keeps the hash
# assignment. Regenerate after a full `make test` with `make unit-shard-weights`.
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


def read_weights(path):
    """{top-level class path (slashes): seconds} from the weight file; raises ValueError on a bad line."""
    weights = {}
    with open(path, encoding="utf-8") as f:
        for no, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 2 or not re.fullmatch(r"[A-Za-z_][\w.]*", parts[0]):
                raise ValueError(f"{path}:{no}: want <class name><TAB><seconds>: {line!r}")
            seconds = float(parts[1])
            if not seconds >= 0:
                raise ValueError(f"{path}:{no}: negative seconds: {line!r}")
            key = parts[0].replace(".", "/")
            if key in weights:
                raise ValueError(f"{path}:{no}: {parts[0]} is named twice")
            weights[key] = seconds
    return weights


def assign(weights, n):
    """The build's assignment: {class path: shard} for every weighted class (LPT)."""
    loads = [0.0] * n
    out = {}
    for name, seconds in sorted(weights.items(), key=lambda kv: (-kv[1], kv[0])):
        lightest = min(range(n), key=lambda i: (loads[i], i))
        loads[lightest] += seconds
        out[name] = lightest
    return out


def shard_of(path, assigned, n):
    """The shard a top-level class path runs in, as app/build.gradle.kts decides it."""
    return assigned.get(path, hash_shard(path, n)) if n > 1 else 0


def weights_from_results(results):
    """{top-level class name (dots): seconds} summed over the testsuites in results/*.xml."""
    totals = {}
    files = sorted(glob.glob(os.path.join(results, "*.xml")))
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


def report(label, sums):
    fastest, slowest = min(sums), max(sums)
    spread = (slowest - fastest) / fastest * 100 if fastest else float("inf")
    print(f"{label}: " + ", ".join(f"shard {i} {s:.1f}s" for i, s in enumerate(sums)))
    print(f"{label}: slowest {slowest:.1f}s, fastest {fastest:.1f}s, slowest {spread:.1f}% over fastest")
    return spread


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--results", help="write the weight file from this directory's JUnit XML first")
    ap.add_argument("--weights", default=WEIGHTS, help="the weight file (default: %(default)s)")
    ap.add_argument("--shards", type=int, help="shard count to predict (default: TEST_SHARDS in the Makefile)")
    ap.add_argument("--list", action="store_true", help="print each shard's classes and seconds")
    args = ap.parse_args()

    if args.results:
        files, totals = weights_from_results(args.results)
        if not totals:
            sys.exit(f"no testsuite in {args.results}/*.xml: run a full `make test` first")
        write_weights(args.weights, totals)
        print(f"wrote {len(totals)} classes, {sum(totals.values()):.1f}s, from {len(files)} reports to {args.weights}")

    n = args.shards if args.shards is not None else make_var("TEST_SHARDS")
    if not isinstance(n, int) or n < 1:
        sys.exit(f"bad shard count: {n}")
    try:
        weights = read_weights(args.weights)
    except ValueError as e:
        sys.exit(str(e))
    assigned = assign(weights, n)
    by_weight = [0.0] * n
    by_hash = [0.0] * n
    for name, seconds in weights.items():
        by_weight[shard_of(name, assigned, n)] += seconds
        by_hash[hash_shard(name, n)] += seconds
    print(f"{len(weights)} classes, {sum(weights.values()):.1f}s over {n} shards; heaviest class "
          f"{max(weights.values(), default=0.0):.1f}s")
    report("hash", by_hash)
    report("weights", by_weight)
    if args.list:
        for i in range(n):
            print(f"shard {i}:")
            for name in sorted((c for c in weights if shard_of(c, assigned, n) == i), key=lambda c: -weights[c]):
                print(f"    {weights[name]:9.3f}  {name}")


if __name__ == "__main__":
    main()
