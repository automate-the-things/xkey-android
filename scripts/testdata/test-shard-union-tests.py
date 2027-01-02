#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Prove that the JVM unit suite's shards cover the whole suite.

app/build.gradle.kts splits testDebugUnitTest with -PtestShards=<n>
-PtestShard=<i>: a class file runs in shard i only when its top-level class
(Gradle's relativePath, pkg/with/slashes/ClassName, cut at the first `$`, so a
nested class goes with its top-level class) is assigned to shard i. The
classes scripts/testdata/unit-shard-weights.tsv weighs are assigned heaviest
first to the shard whose predicted seconds (its slowest JVM's, its classes
dealt in name order to the build's testForks JVMs) with them are least; any
other class goes to
Math.floorMod(<top-level class path>.hashCode(), n). This script lists the
test classes, applies the same assignment (scripts/unit-shard-weights.py, with
Java's 32-bit String.hashCode and floorMod), and checks, for the Integration
matrix's count (--shards, default IT_SHARDS from the Makefile) and for the
Unit tests job's count (TEST_SHARDS from the Makefile), with one more class
the weight file does not name added to the suite:

  - every class is in exactly one shard, and the shards' counts sum to the
    unsharded total;
  - the union of the n shards equals the unsharded set (n = 1);
  - the class the weight file does not name runs in its hash shard;
  - no shard is empty;
  - the slowest shard's predicted seconds over the fastest's is printed (a
    warning, not a failure, over 20%).

It also checks that the build's filter lines are still the ones this script
models, so the two cannot drift apart, that the hash matches Java's on known
values, and that the weighted assignment gives a known answer on a fixture.
Weight file entries for classes the suite no longer has are a warning.

Classes come from the unit test sources (TEST_SOURCE_SETS; the `package` line and each
top-level `class` / `object` declared at column 0 whose body holds `@Test`),
or with --classes-dir <dir>... from compiled .class files (cut at the first
`$`, deduplicated). --list prints each shard's classes.

Usage: python3 -I scripts/testdata/test-shard-union-tests.py [--shards N]
       [--list] [--root DIR] [--weights FILE] [--classes-dir DIR ...]
"""
import argparse
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FILTER_LINES = (
    "val weightFile = rootProject.layout.projectDirectory.file(\"scripts/testdata/unit-shard-weights.tsv\")",
    "weights.sortedWith(compareByDescending<Pair<String, Double>> { it.second }.thenBy { it.first })",
    "val members = List(testShards) { sortedMapOf<String, Double>() }",
    "shard.values.forEachIndexed { k, seconds -> loads[k % testForks] += seconds }",
    "val withIt = members.map { it.toSortedMap().apply { put(name, seconds) } }",
    "val lightest = members.indices.minWith(compareBy<Int> { predicted(withIt[it]) }.thenBy { it })",
    "maxParallelForks = testForks",
    "val path = element.relativePath.pathString",
    "val owner = path.substringBefore('$').removeSuffix(\".class\")",
    "(assigned[owner] ?: Math.floorMod(owner.hashCode(), shards)) != shard",
)
# A top-level class the weight file never names: it must run, in its hash shard.
UNWEIGHTED = "com/automatethethings/xkey/shardcheck/NotInTheWeightFileTest"
sys.dont_write_bytecode = True  # no __pycache__ in the tree
_spec = importlib.util.spec_from_file_location(
    "unit_shard_weights", os.path.join(os.path.dirname(HERE), "unit-shard-weights.py"))
usw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(usw)
TEST_SOURCE_SETS = ("app/src/test", "app/src/testDebug", "app/src/sharedTest")
failures = []
warnings = []

DECL = re.compile(
    r"^(?:@[A-Za-z_][\w.]*(?:\([^)\n]*\))?\s+)*"
    r"(?:(?:public|internal|private|protected|abstract|open|final|data|sealed|enum|inner|annotation|value)\s+)*"
    r"(?:class|object)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.M)
PACKAGE = re.compile(r"^package\s+([A-Za-z_][\w.]*)", re.M)


def check(cond, msg):
    if not cond:
        failures.append(msg)
        print(f"FAIL: {msg}")
    else:
        print(f"PASS: {msg}")


def java_hash(s):
    """Java's String.hashCode: 31-polynomial over UTF-16 code units, 32-bit signed."""
    h = 0
    data = s.encode("utf-16-be")
    for i in range(0, len(data), 2):
        h = (31 * h + ((data[i] << 8) | data[i + 1])) & 0xFFFFFFFF
    return h - (1 << 32) if h >= (1 << 31) else h


def floor_mod(x, n):
    # Python's % on ints is a floor modulus, as Math.floorMod is.
    return x % n


def shard_of(path, n, assigned):
    return usw.shard_of(path.split("$", 1)[0].removesuffix(".class"), assigned, n)


def make_var(makefile, name):
    with open(makefile, encoding="utf-8") as f:
        m = re.search(rf"^{name}\s*\?=\s*([0-9]+)\s*$", f.read(), re.M)
    return int(m.group(1)) if m else None


def classes_from_sources(root):
    found = set()
    for rel in TEST_SOURCE_SETS:
        base = os.path.join(root, rel)
        for dirpath, _, files in os.walk(base):
            for name in sorted(files):
                if not name.endswith((".kt", ".java")):
                    continue
                with open(os.path.join(dirpath, name), encoding="utf-8") as f:
                    text = f.read()
                if "@Test" not in text:
                    continue
                pm = PACKAGE.search(text)
                prefix = pm.group(1).replace(".", "/") + "/" if pm else ""
                for m in DECL.finditer(text):
                    # A declaration's body runs to the next top-level
                    # declaration (or the end of the file).
                    nxt = DECL.search(text, m.end())
                    body = text[m.start():nxt.start() if nxt else len(text)]
                    if "@Test" in body:
                        found.add(prefix + m.group(1))
    return found


def classes_from_dirs(dirs):
    found = set()
    for base in dirs:
        for dirpath, _, files in os.walk(base):
            for name in files:
                if name.endswith(".class"):
                    rel = os.path.relpath(os.path.join(dirpath, name), base).replace(os.sep, "/")
                    found.add(rel.split("$", 1)[0].removesuffix(".class"))
    return found


def prove(classes, n, label, show, weights, forks):
    classes = classes | {UNWEIGHTED}
    assigned = usw.assign(weights, n, forks)
    print(f"\n== {label}: {n} shards over {len(classes)} classes "
          f"({len(classes - weights.keys())} not in the weight file, {UNWEIGHTED} among them) ==")
    shards = [set() for _ in range(n)]
    for c in classes:
        shards[shard_of(c, n, assigned)].add(c)
    counts = [len(s) for s in shards]
    weighed = [[weights[c] for c in s if c in weights] for s in shards]
    seconds = [usw.predicted({c: weights[c] for c in s if c in weights}, forks) for s in shards]
    for i, s in enumerate(shards):
        print(f"shard {i}: {len(s)} classes, {sum(weighed[i]):.1f}s weighed, {seconds[i]:.1f}s predicted")
        if show:
            for c in sorted(s):
                print(f"    {c}")
    unsharded = {c for c in classes if shard_of(c, 1, usw.assign(weights, 1, forks)) == 0}
    union = set().union(*shards)
    in_two = [c for c in classes if sum(c in s for s in shards) != 1]
    check(sum(counts) == len(classes) and not in_two,
          f"{label}: every class is in exactly one of the {n} shards (sum {sum(counts)}, total {len(classes)}, misplaced {in_two[:5]})")
    check(union == unsharded == classes,
          f"{label}: the union of the {n} shards is the unsharded set (lost {sorted(unsharded - union)[:5]}, extra {sorted(union - unsharded)[:5]})")
    home = [i for i, s in enumerate(shards) if UNWEIGHTED in s]
    check(UNWEIGHTED not in weights and home == [usw.hash_shard(UNWEIGHTED, n) if n > 1 else 0],
          f"{label}: a class the weight file does not name runs once, in its hash shard: shard {home}")
    check(all(counts), f"{label}: no shard is empty: {counts}")
    spread = (max(seconds) - min(seconds)) / min(seconds) * 100 if min(seconds) else float("inf")
    print(f"{label}: classes per shard {min(counts)}..{max(counts)}; predicted seconds "
          f"{min(seconds):.1f}..{max(seconds):.1f} (slowest {spread:.1f}% over fastest)")
    if weights and spread > 20:
        warnings.append(f"{label}: the slowest shard's predicted seconds are {spread:.1f}% over the fastest's")
    return counts


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--shards", type=int, help="the Integration matrix's shard count (default: IT_SHARDS in the Makefile)")
    ap.add_argument("--list", action="store_true", help="print each shard's classes")
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(HERE)), help="the repository root")
    ap.add_argument("--classes-dir", nargs="+", default=[], help="read compiled .class files instead of the sources")
    ap.add_argument("--weights", help="the weight file (default: scripts/testdata/unit-shard-weights.tsv under --root)")
    args = ap.parse_args()

    # The hash is Java's.
    check(java_hash("") == 0 and java_hash("hello") == 99162322
          and java_hash("polygenelubricants") == -2147483648
          and floor_mod(-2147483648, 5) == 2 and floor_mod(-7, 3) == 2,
          "String.hashCode and Math.floorMod match Java's on known values")

    # A shard's predicted seconds are its slowest JVM's, its classes dealt to
    # the JVMs in name order. The weighted assignment: heaviest first (ties by
    # name) to the shard whose predicted seconds with it are least (ties to
    # the lowest shard). With 4 JVMs the 8s class runs alone: the six 2s
    # classes dealt over the other shard's JVMs take 4s.
    check(usw.predicted({"p/A": 1.0, "p/B": 5.0, "p/C": 1.0}, 2) == 5.0
          and usw.predicted({"p/A": 5.0, "p/B": 1.0, "p/C": 1.0}, 2) == 6.0,
          "a shard's predicted seconds are its slowest JVM's, its classes dealt in name order")
    fixture = {"p/A": 8.0, "p/B": 2.0, "p/C": 2.0, "p/D": 2.0, "p/E": 2.0, "p/F": 2.0, "p/G": 2.0}
    want = {"p/A": 0, "p/B": 1, "p/C": 1, "p/D": 1, "p/E": 1, "p/F": 1, "p/G": 1}
    ties = {"p/A": 5.0, "p/B": 4.0, "p/D": 3.0, "p/C": 3.0, "p/E": 2.0}
    check(usw.assign(fixture, 2, 4) == want
          and usw.assign(ties, 2, 2) == {"p/A": 0, "p/B": 1, "p/C": 1, "p/D": 0, "p/E": 1}
          and usw.assign(fixture, 1, 4) == dict.fromkeys(fixture, 0)
          and usw.shard_of("p/Z", usw.assign(fixture, 2, 4), 2) == usw.hash_shard("p/Z", 2),
          "the weighted assignment is heaviest first to the least predicted shard, unweighted classes by hash")

    # The build still splits with the assignment modelled here.
    with open(os.path.join(args.root, "app/build.gradle.kts"), encoding="utf-8") as f:
        build = f.read()
    missing = [line for line in FILTER_LINES if line not in build]
    check(not missing, f"app/build.gradle.kts assigns each class by weight, else by floorMod(top-level class path hashCode, testShards) (missing {missing})")

    weights_file = args.weights or os.path.join(args.root, "scripts/testdata/unit-shard-weights.tsv")
    if not os.path.exists(weights_file):
        # The build reads a missing weight file as empty: every class by hash.
        weights = {}
        warnings.append(f"no {weights_file}: every class is assigned by hash")
    else:
        try:
            weights = usw.read_weights(weights_file)
            check(len(weights) > 0, f"{weights_file} weighs {len(weights)} classes")
        except (OSError, ValueError) as e:
            weights = {}
            check(False, f"{weights_file} reads: {e}")

    makefile = os.path.join(args.root, "Makefile")
    it_shards = args.shards if args.shards is not None else make_var(makefile, "IT_SHARDS")
    unit_shards = make_var(makefile, "TEST_SHARDS")
    check(isinstance(it_shards, int) and it_shards >= 1, f"the Integration shard count is a positive number: {it_shards}")
    check(isinstance(unit_shards, int) and unit_shards >= 1, f"the Makefile's TEST_SHARDS is a positive number: {unit_shards}")

    if args.classes_dir:
        classes = classes_from_dirs(args.classes_dir)
        source = "compiled classes in " + " ".join(args.classes_dir)
    else:
        classes = classes_from_sources(args.root)
        source = "test sources under " + ", ".join(TEST_SOURCE_SETS)
    print(f"{len(classes)} test classes from {source}")
    check(len(classes) > 0, "the suite has test classes")
    stale = sorted(weights.keys() - classes)
    if stale and not args.classes_dir:
        warnings.append(f"{len(stale)} weighed class(es) not in the suite, e.g. {stale[:3]}: run make unit-shard-weights")

    try:
        forks = usw.build_forks(args.root)
        check(forks >= 1, f"app/build.gradle.kts runs each shard in {forks} test JVMs")
    except (OSError, ValueError) as e:
        check(False, f"app/build.gradle.kts names its test JVMs: {e}")

    if classes and failures == []:
        prove(classes, it_shards, "Integration (IT_SHARDS)", args.list, weights, forks)
        prove(classes, unit_shards, "Unit tests (TEST_SHARDS)", args.list, weights, forks)

    for w in warnings:
        print(f"WARNING: {w}")
    print(f"\n{len(failures)} failure(s)")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
