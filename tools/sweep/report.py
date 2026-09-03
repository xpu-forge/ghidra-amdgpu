#!/usr/bin/env python3
"""Group a sweep's disagreements so each one can be judged individually.

The point of grouping by (oracle mnemonic, ghidra mnemonic, class) rather than
listing rows is that one defect usually shows up in thousands of words, and a
list of rows hides how few distinct defects there are.
"""
import collections
import os
import pickle
import sys

CLASSES = [
    "EXACT",
    "OPERANDS",
    "MNEMONIC",
    "LENGTH",
    "GAP",
    "REJECT_OK",
    "OVERCLAIM",
    "ORACLE_CRASH",
    "NO_ORACLE_SLOT",
    "NO_GHIDRA_SLOT",
]


def load(outdir):
    return pickle.load(open(os.path.join(outdir, "cmp.pkl"), "rb"))


def summary(rows):
    st = collections.Counter(r[5] for r in rows)
    dec = sum(st[c] for c in ("EXACT", "OPERANDS", "MNEMONIC", "LENGTH", "GAP"))
    rej = st["REJECT_OK"] + st["OVERCLAIM"]
    return st, dec, rej


def main(outdir, what="all", limit=40):
    rows = load(outdir)
    st, dec, rej = summary(rows)
    tot = sum(st.values())
    print(f"{outdir}: {tot} words")
    for k in CLASSES:
        if st[k]:
            print(f"  {k:16s} {st[k]:9d}  {100.0*st[k]/tot:6.2f}%")
    if dec:
        print(f"  oracle decoded : {dec:9d}   agreement {100.0*st['EXACT']/dec:6.2f}%")
    if rej:
        print(
            f"  oracle rejected: {rej:9d}   agreement {100.0*st['REJECT_OK']/rej:6.2f}%"
        )
    groups = collections.defaultdict(list)
    for r in rows:
        if r[5] in ("EXACT", "REJECT_OK"):
            continue
        if what != "all" and r[5] != what:
            continue
        groups[(r[5], r[6], r[7])].append(r)
    print(f"\n{len(groups)} distinct (class, oracle, ghidra) groups")
    for k, v in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:limit]:
        ex = v[0]
        print(f"\n{len(v):7d}  {k[0]}  {k[1]!r} -> {k[2]!r}   [{ex[3]} {ex[4]}]")
        for e in v[:3]:
            print(f"          w={e[1]:08x} {e[2]:08x}")
            print(f"          llvm  : {e[8]}")
            print(f"          ghidra: {e[9]}")


if __name__ == "__main__":
    main(
        sys.argv[1],
        sys.argv[2] if len(sys.argv) > 2 else "all",
        int(sys.argv[3]) if len(sys.argv) > 3 else 40,
    )
