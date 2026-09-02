#!/usr/bin/env python3
"""Before/after over the SAME set of code objects.

A run in which some object failed to decode has a different denominator; only
objects decoded in every run being compared are counted, so the before and
after figures cannot drift apart for a reason other than the grammar.
"""
import collections
import json
import os
import pickle
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compare import compare  # noqa: E402  -- must follow the sys.path.insert above
from corpus import load  # noqa: E402  -- must follow the sys.path.insert above

ROOT = os.environ.get("AMDREV_WORK", os.path.dirname(os.path.abspath(__file__)))
RUNS = sys.argv[1:] or ["out_before", "out_p1"]
T = pickle.load(open(os.path.join(ROOT, "truth.pkl"), "rb"))
ents = {e["key"]: e for e in load()}

keys = [
    k
    for k, t in T.items()
    if t
    and all(
        (
            os.path.getsize(os.path.join(ROOT, r, k + ".txt")) > 0
            if os.path.exists(os.path.join(ROOT, r, k + ".txt"))
            else False
        )
        for r in RUNS
    )
]
print(
    f"{len(keys)} code objects decoded in every run; "
    f"{sum(len(T[k]) for k in keys)} instructions\n"
)

ORDER = ["EXACT", "OPERANDS", "MNEMONIC", "LENGTH", "BADDECODE", "MISSING"]
res = {}
for r in RUNS:
    tot = collections.Counter()
    perfam = collections.defaultdict(collections.Counter)
    pervar = collections.defaultdict(collections.Counter)
    shapes = collections.Counter()
    ex = {}
    for k in keys:
        c = compare(k, T[k], os.path.join(ROOT, r, k + ".txt"))
        if not c:
            continue
        tot.update(c["stats"])
        pervar[ents[k]["variant"]].update(c["stats"])
        for f, s in c["perfam"].items():
            perfam[f].update(s)
        shapes.update(c["shapes"])
        for s, e in c["examples"].items():
            ex.setdefault(s, e)
    res[r] = (tot, perfam, pervar, shapes, ex)


def pct(c):
    n = sum(c.values()) or 1
    return 100.0 * c["EXACT"] / n


print("OVERALL exact-match")
for r in RUNS:
    t = res[r][0]
    print(
        f"  {r:<12} {pct(t):6.2f}%   " + "  ".join(f"{k.lower()}={t[k]}" for k in ORDER)
    )
print("\nBY SLEIGH VARIANT")
for v in sorted(res[RUNS[0]][2]):
    row = "  ".join(f"{r}={pct(res[r][2][v]):5.1f}%" for r in RUNS)
    print(f"  {v:<8} n={sum(res[RUNS[0]][2][v].values()):<8} {row}")
print("\nBY FAMILY")
fams = sorted(res[RUNS[0]][1], key=lambda f: -sum(res[RUNS[0]][1][f].values()))
for f in fams:
    row = "  ".join(f"{r}={pct(res[r][1][f]):5.1f}%" for r in RUNS)
    print(f"  {f:<14} n={sum(res[RUNS[0]][1][f].values()):<8} {row}")
last = RUNS[-1]
print(f"\nTOP REMAINING DEFECTS ({last})")
for (lm, gm, v), c in res[last][3].most_common(30):
    e = res[last][4][(lm, gm, v)]
    print(f"  {c:>7}  {v:<9} {lm} -> {gm}")
    print(f"           llvm: {e[1][:92]}")
    print(f"           ghid: {e[2][:92]}")
json.dump(
    {
        r: {
            "total": dict(res[r][0]),
            "pervar": {k: dict(v) for k, v in res[r][2].items()},
            "perfam": {k: dict(v) for k, v in res[r][1].items()},
        }
        for r in RUNS
    },
    open(os.path.join(ROOT, "before_after.json"), "w"),
    indent=1,
)
