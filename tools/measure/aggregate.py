#!/usr/bin/env python3
import collections
import json
import os
import pickle
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compare import compare  # noqa: E402  -- must follow the sys.path.insert above
from corpus import load  # noqa: E402  -- must follow the sys.path.insert above

ROOT = os.environ.get("AMDREV_WORK", os.path.dirname(os.path.abspath(__file__)))
OUT = sys.argv[1] if len(sys.argv) > 1 else "out_before"
T = pickle.load(open(os.path.join(ROOT, "truth.pkl"), "rb"))
ents = {e["key"]: e for e in load()}

tot = collections.Counter()
perfam = collections.defaultdict(collections.Counter)
pervar = collections.defaultdict(collections.Counter)
shapes = collections.Counter()
ex = {}
done = skipped = 0
for k, truth in sorted(T.items()):
    g = os.path.join(ROOT, OUT, k + ".txt")
    if not truth or not os.path.exists(g) or os.path.getsize(g) == 0:
        skipped += 1
        continue
    r = compare(k, truth, g)
    if not r:
        skipped += 1
        continue
    done += 1
    tot.update(r["stats"])
    pervar[ents[k]["variant"]].update(r["stats"])
    for f, s in r["perfam"].items():
        perfam[f].update(s)
    shapes.update(r["shapes"])
    for s, e in r["examples"].items():
        ex.setdefault(s, e)

ORDER = ["EXACT", "OPERANDS", "MNEMONIC", "LENGTH", "BADDECODE", "MISSING"]


def row(name, st):
    t = sum(st.values()) or 1
    cells = "  ".join(f"{v.lower()}={st[v]}" for v in ORDER[1:] if st[v])
    return f"  {name:<14} n={t:<8} EXACT={100.0*st['EXACT']/t:5.1f}%   {cells}"


n = sum(tot.values())
print(
    f"corpus: {done} code objects compared, {skipped} skipped, {n} instructions ({OUT})\n"
)
print("OVERALL")
print(row("all", tot))
print("\nBY SLEIGH VARIANT")
for v, s in sorted(pervar.items()):
    print(row(v, s))
print("\nBY FAMILY")
for f, s in sorted(perfam.items(), key=lambda kv: -sum(kv[1].values())):
    print(row(f, s))
print(f"\nTOP MISMATCH SHAPES ({len(shapes)} distinct)")
for (lm, gm, v), c in shapes.most_common(40):
    e = ex[(lm, gm, v)]
    print(f"  {c:>7}  {v:<9} {lm} -> {gm}")
    print(f"           llvm: {e[1][:96]}")
    print(f"           ghid: {e[2][:96]}")
json.dump(
    {
        "total": dict(tot),
        "perfam": {k: dict(v) for k, v in perfam.items()},
        "pervar": {k: dict(v) for k, v in pervar.items()},
        "shapes": {f"{a}|{b}|{c}": n for (a, b, c), n in shapes.most_common(400)},
        "examples": {f"{a}|{b}|{c}": v for (a, b, c), v in list(ex.items())[:400]},
    },
    open(os.path.join(ROOT, f"agreement_{OUT}.json"), "w"),
    indent=1,
)
