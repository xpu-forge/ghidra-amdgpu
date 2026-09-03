#!/usr/bin/env python3
"""Which of the mnemonics the grammar defines has the sweep actually verified?

"Verified" means: some word in the sweep reached that mnemonic and the oracle
rendered the instruction the same way, character for character.  A mnemonic
the grammar prints but the oracle never agrees with is NOT verified, however
many words reached it -- and the reason it was not is worth more than the
count, so each unverified mnemonic is reported with what happened instead:

  llvm-refuses  every word that reached it, llvm declined to decode -- the
                grammar defines an encoding the vendor disassembler does not
  renders-differently  llvm decodes it, under this name, but prints it
                differently
  names-differently    llvm decodes it under another name
  never-reached the sweep never produced a word that reached it at all
"""
import collections
import os
import pickle
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from grammar import MEASURABLE, mnemonics  # noqa: E402

W = os.environ.get("AMDREV_SWEEP", "work/amdsweep")


def load(v, dirs):
    rows = []
    for d in dirs:
        p = os.path.join(W, d, "cmp.pkl")
        if os.path.exists(p):
            rows += pickle.load(open(p, "rb"))
    return rows


def main(extra_dirs=()):
    tot_def = tot_ok = 0
    verdicts = {}
    for v in MEASURABLE:
        defined = mnemonics(v)
        rows = load(v, [v] + [f"{v}-{d}" for d in extra_dirs])
        exact = set()
        seen = collections.defaultdict(collections.Counter)
        for r in rows:
            g = r[7]
            if r[5] == "EXACT":
                exact.add(g)
            if g:
                seen[g][r[5]] += 1
        miss = sorted(defined - exact)
        tot_def += len(defined)
        tot_ok += len(defined & exact)
        vd = {}
        for m in miss:
            c = seen.get(m)
            if not c:
                vd[m] = "never-reached"
            elif c["OVERCLAIM"] and not (c["OPERANDS"] + c["MNEMONIC"] + c["LENGTH"]):
                vd[m] = "llvm-refuses"
            elif c["OPERANDS"] or c["LENGTH"]:
                vd[m] = "renders-differently"
            else:
                vd[m] = "names-differently"
        verdicts[v] = vd
        by = collections.Counter(vd.values())
        print(
            f"{v:8s} defined {len(defined):5d}  verified {len(defined & exact):5d} "
            f"({100.0*len(defined & exact)/len(defined):6.2f}%)  unverified "
            f"{len(miss):4d} {dict(by)}"
        )
    print(
        f"{'all':8s} defined {tot_def:5d}  verified {tot_ok:5d} "
        f"({100.0*tot_ok/tot_def:6.2f}%)"
    )
    return verdicts


if __name__ == "__main__":
    vd = main(sys.argv[1:])
    for v, d in vd.items():
        byk = collections.defaultdict(list)
        for m, k in d.items():
            byk[k].append(m)
        for k, ms in sorted(byk.items()):
            print(f"\n{v} {k} ({len(ms)}):")
            print("   " + " ".join(sorted(ms)))
