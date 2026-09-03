#!/usr/bin/env python3
"""One table for the whole sweep: agreement split into the two halves the
oracle defines -- words it decoded, and words it rejected.

They are reported separately on purpose.  A grammar that decodes nothing
scores 100% on the second half, and one that decodes everything scores 100%
on the first; only both together say anything.
"""
import collections
import os
import pickle
import sys

W = os.environ.get("AMDREV_SWEEP", "work/amdsweep")
VARIANTS = ["gfx803", "gfx900", "gfx90a", "gfx942", "gfx1030", "gfx1100"]
DEC = ("EXACT", "OPERANDS", "MNEMONIC", "LENGTH", "GAP")


def main(suffixes=()):
    """`suffixes` names extra sweep directories, as <variant>-<suffix>."""
    tot = collections.Counter()
    print(
        f"{'variant':9s} {'words':>9s} {'decoded':>9s} {'agree':>9s} "
        f"{'':>7s} {'rejected':>9s} {'declined':>9s}"
    )
    for v in VARIANTS:
        st = collections.Counter()
        for d in [v] + [f"{v}-{x}" for x in suffixes]:
            p = os.path.join(W, d, "cmp.pkl")
            if not os.path.exists(p):
                continue
            st.update(r[5] for r in pickle.load(open(p, "rb")))
        dec = sum(st[c] for c in DEC)
        rej = st["REJECT_OK"] + st["OVERCLAIM"]
        tot.update(st)
        print(
            f"{v:9s} {sum(st.values()):9d} {dec:9d} {st['EXACT']:9d} "
            f"{100.0*st['EXACT']/max(dec, 1):6.2f}% {rej:9d} {st['REJECT_OK']:9d} "
            f"{100.0*st['REJECT_OK']/max(rej, 1):6.2f}%"
        )
    dec = sum(tot[c] for c in DEC)
    rej = tot["REJECT_OK"] + tot["OVERCLAIM"]
    print("-" * 74)
    print(
        f"{'all':9s} {sum(tot.values()):9d} {dec:9d} {tot['EXACT']:9d} "
        f"{100.0*tot['EXACT']/max(dec, 1):6.2f}% {rej:9d} {tot['REJECT_OK']:9d} "
        f"{100.0*tot['REJECT_OK']/max(rej, 1):6.2f}%"
    )
    print()
    for k, n in tot.most_common():
        print(f"  {k:16s} {n:9d}")


if __name__ == "__main__":
    main(sys.argv[1:])
