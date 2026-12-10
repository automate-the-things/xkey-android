#!/usr/bin/env python3
"""Prove that the JVM unit suite's shards cover the whole suite.

app/build.gradle.kts splits testDebugUnitTest with -PtestShards=<n>
-PtestShard=<i>: a class file runs in shard i only when
Math.floorMod(<top-level class path>.hashCode(), n) == i, where the path is
Gradle's relativePath (pkg/with/slashes/ClassName) cut at the first `$`, so a
nested class goes with its top-level class. This script lists the test
classes, applies the same function (Java's 32-bit String.hashCode and
floorMod), and checks, for the Integration matrix's count (--shards, default
IT_SHARDS from the Makefile) and for the Unit tests job's count (TEST_SHARDS
from the Makefile):

  - every class is in exactly one shard, and the shards' counts sum to the
    unsharded total;
  - the union of the n shards equals the unsharded set (n = 1);
  - no shard is empty;
  - the largest shard's distance from the mean is printed (a warning, not a
    failure, over 10%).

It also checks that the build's filter line is still the one this script
models, so the two cannot drift apart, and that the hash matches Java's on
known values.

Classes come from the sources under app/src/test (the `package` line and each
top-level `class` / `object` declared at column 0 whose body holds `@Test`),
or with --classes-dir <dir>... from compiled .class files (cut at the first
`$`, deduplicated). --list prints each shard's classes.

Usage: python3 -I scripts/testdata/test-shard-union-tests.py [--shards N]
       [--list] [--root DIR] [--classes-dir DIR ...]
"""
import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FILTER_LINE = ("Math.floorMod(path.substringBefore('$').removeSuffix(\".class\").hashCode(), shards) != shard")
TEST_SOURCE_SETS = ("app/src/test", "app/src/testDebug")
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


def shard_of(path, n):
    return floor_mod(java_hash(path.split("$", 1)[0].removesuffix(".class")), n)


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


def prove(classes, n, label, show):
    print(f"\n== {label}: {n} shards over {len(classes)} classes ==")
    shards = [set() for _ in range(n)]
    for c in classes:
        shards[shard_of(c, n)].add(c)
    counts = [len(s) for s in shards]
    for i, s in enumerate(shards):
        print(f"shard {i}: {len(s)} classes")
        if show:
            for c in sorted(s):
                print(f"    {c}")
    unsharded = {c for c in classes if shard_of(c, 1) == 0}
    union = set().union(*shards)
    in_two = [c for c in classes if sum(c in s for s in shards) != 1]
    check(sum(counts) == len(classes) and not in_two,
          f"{label}: every class is in exactly one of the {n} shards (sum {sum(counts)}, total {len(classes)}, misplaced {in_two[:5]})")
    check(union == unsharded == classes,
          f"{label}: the union of the {n} shards is the unsharded set (lost {sorted(unsharded - union)[:5]}, extra {sorted(union - unsharded)[:5]})")
    check(all(counts), f"{label}: no shard is empty: {counts}")
    mean = len(classes) / n
    over = (max(counts) - mean) / mean * 100 if mean else 0.0
    print(f"{label}: mean {mean:.1f}, largest {max(counts)} ({over:+.1f}% from the mean), smallest {min(counts)}")
    if over > 10:
        warnings.append(f"{label}: the largest shard is {over:.1f}% over the mean")
    return counts


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--shards", type=int, help="the Integration matrix's shard count (default: IT_SHARDS in the Makefile)")
    ap.add_argument("--list", action="store_true", help="print each shard's classes")
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(HERE)), help="the repository root")
    ap.add_argument("--classes-dir", nargs="+", default=[], help="read compiled .class files instead of the sources")
    args = ap.parse_args()

    # The hash is Java's.
    check(java_hash("") == 0 and java_hash("hello") == 99162322
          and java_hash("polygenelubricants") == -2147483648
          and floor_mod(-2147483648, 5) == 2 and floor_mod(-7, 3) == 2,
          "String.hashCode and Math.floorMod match Java's on known values")

    # The build still splits with the function modelled here.
    with open(os.path.join(args.root, "app/build.gradle.kts"), encoding="utf-8") as f:
        build = f.read()
    check(FILTER_LINE in build and "val path = element.relativePath.pathString" in build,
          "app/build.gradle.kts filters each class by floorMod(top-level class path hashCode, testShards)")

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

    if classes and failures == []:
        prove(classes, it_shards, "Integration (IT_SHARDS)", args.list)
        prove(classes, unit_shards, "Unit tests (TEST_SHARDS)", args.list)

    for w in warnings:
        print(f"WARNING: {w}")
    print(f"\n{len(failures)} failure(s)")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
