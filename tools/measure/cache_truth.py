#!/usr/bin/env python3
"""Cache the llvm-objdump oracle decode for the whole corpus."""
import concurrent.futures as cf
import os
import pickle
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from corpus import load  # noqa: E402  -- must follow the sys.path.insert above
from oracle import truth  # noqa: E402  -- must follow the sys.path.insert above

ROOT = os.environ.get("AMDREV_WORK", os.path.dirname(os.path.abspath(__file__)))


def one(e):
    try:
        rows, err = truth(e["path"])
    except Exception as ex:
        return e["key"], [], f"EXC {ex}"
    return e["key"], rows, err


if __name__ == "__main__":
    ents = load()
    out, errs = {}, {}
    with cf.ThreadPoolExecutor(8) as ex:
        for k, rows, err in ex.map(one, ents):
            out[k] = rows
            if not rows:
                errs[k] = (err or "")[:200]
    pickle.dump(out, open(os.path.join(ROOT, "truth.pkl"), "wb"))
    n = sum(len(v) for v in out.values())
    print(f"{len(out)} objects, {n} oracle instructions, {len(errs)} empty")
    for k, v in sorted(errs.items()):
        print("  EMPTY", k, v.replace("\n", " ")[:150])
