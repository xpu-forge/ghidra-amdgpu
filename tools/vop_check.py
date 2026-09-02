#!/usr/bin/env python3
"""Replay the derived VOP tables against the whole test corpus.

The tables in vop_tables.json come from synthetic probes.  This replays them
against every vector instruction llvm-objdump decoded in the corpus and
reports every template that does not reproduce llvm's text exactly, so an
error in the derivation shows up as a count rather than as a plausible table.
"""
from __future__ import annotations

import collections
import json
import os
import pickle
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "measure"))
from corpus import load  # noqa: E402
from vop_template import GEN_OF, reg, s_name, s_pair, src9  # noqa: E402

V3PFX = {
    "gfx7": 0b110100,
    "gfx8": 0b110100,
    "gfx9": 0b110100,
    "gfx10": 0b110101,
    "gfx11": 0b110101,
}


def classify(gen, w0):
    t6, t7, t9 = w0 >> 26, w0 >> 25, w0 >> 23
    if t7 == 0b0111111:
        return "VOP1", (w0 >> 9) & 0xFF
    if t7 == 0b0111110:
        return "VOPC", (w0 >> 17) & 0xFF
    if (w0 >> 31) == 0:
        return "VOP2", (w0 >> 25) & 0x3F
    if gen in ("gfx7", "gfx8", "gfx9"):
        if t9 == 0b110100111:
            return "VOP3P", (w0 >> 16) & 0x7F
        if t6 == 0b110100:
            return "VOP3", (w0 >> 16) & 0x3FF
    else:
        if t6 == 0b110101:
            return "VOP3", (w0 >> 16) & 0x3FF
        if t6 == 0b110011:
            return "VOP3P", (w0 >> 16) & 0x7F
    return None, None


def fields(cls, ws):
    w0 = ws[0]
    w1 = ws[1] if len(ws) > 1 else 0
    if cls == "VOP1":
        return dict(
            vdst=(w0 >> 17) & 0xFF, src0=w0 & 0x1FF, lit=ws[1] if len(ws) > 1 else 0
        )
    if cls == "VOP2":
        return dict(
            vdst=(w0 >> 17) & 0xFF,
            vsrc1=(w0 >> 9) & 0xFF,
            src0=w0 & 0x1FF,
            lit=ws[1] if len(ws) > 1 else 0,
        )
    if cls == "VOPC":
        return dict(
            vsrc1=(w0 >> 9) & 0xFF, src0=w0 & 0x1FF, lit=ws[1] if len(ws) > 1 else 0
        )
    return dict(
        vdst=w0 & 0xFF,
        m=(w0 >> 8) & 0x7F,
        clamp=(w0 >> 15) & 1,
        src0=w1 & 0x1FF,
        src1=(w1 >> 9) & 0x1FF,
        src2=(w1 >> 18) & 0x1FF,
        omod=(w1 >> 27) & 3,
        neg=(w1 >> 29) & 7,
        lit=ws[2] if len(ws) > 2 else 0,
    )


SRCI = {"src0": 0, "src1": 1, "src2": 2}


def render(gen, cls, tpl, f):
    ops = []
    for i, sl in enumerate(tpl["slots"]):
        name, kind, w = sl[0], sl[1], sl[2]
        if name == "const":
            ops.append(kind)
            continue
        if name == "lit":
            ops.append(f'0x{f["lit"]:x}')
            continue
        v = f[name]
        acc = False
        if tpl.get("mai"):
            tg = tpl.get("toggle", {})
            if i in tg.get("clamp", []) and f["clamp"]:
                acc = not acc
            if i in tg.get("om1", []) and (f["omod"] & 1):
                acc = not acc
            if i in tg.get("om2", []) and (f["omod"] & 2):
                acc = not acc
        if kind == "src9":
            if (v & 0x1FF) == 0xFF:
                t = f'0x{f["lit"]:x}'
            else:
                t = src9(gen, v, w, acc=acc)
        elif kind == "asrc9":
            t = src9(gen, v, w, acc=not acc)
        elif kind == "v":
            t = reg("a" if acc else "v", v, w)
        elif kind == "a":
            t = reg("v" if acc else "a", v, w)
        elif kind == "s":
            t = s_name(gen, v) if w == 1 else s_pair(gen, v)
        else:
            return None
        if t is None:
            return None
        for b, j in tpl.get("abs", {}).items():
            if j == i and (f["m"] >> int(b)) & 1:
                t = "|" + t + "|"
        for b, j in tpl.get("neg", {}).items():
            if j == i and (f["neg"] >> int(b)) & 1:
                t = "-" + t
        ops.append(t)
    out = tpl["mn"] + (" " + ", ".join(ops) if ops else "")
    if cls in ("VOP3", "VOP3P"):
        out += suffixes(tpl, f)
    return out


def suffixes(tpl, f):
    s = ""
    if tpl.get("mai"):
        cbsz, abid, blgp = f["m"] & 7, (f["m"] >> 3) & 15, f["neg"]
        if cbsz:
            s += f" cbsz:{cbsz}"
        if abid:
            s += f" abid:{abid}"
        if blgp:
            s += f" blgp:{blgp}"
        return s
    n = tpl.get("opsel") or 0
    if n:
        bits = [(f["m"] >> (3 + i)) & 1 for i in range(n)]
        if any(bits):
            s += " op_sel:[" + ",".join(str(b) for b in bits) + "]"
    hi = tpl.get("opselhi")
    if hi:
        mode, n2 = hi
        bits = [f["omod"] & 1, (f["omod"] >> 1) & 1, (f["m"] >> 6) & 1][:n2]
        if (
            (mode == "omit_ones" and not all(bits))
            or (mode == "omit_zero" and any(bits))
            or mode == "always"
        ):
            s += " op_sel_hi:[" + ",".join(str(b) for b in bits) + "]"
    if hi:  # packed forms: neg_lo / neg_hi rather than '-' and '| |'
        n2 = hi[1]
        nl = [(f["neg"] >> i) & 1 for i in range(n2)]
        nh = [(f["m"] >> i) & 1 for i in range(n2)]
        if any(nl):
            s += " neg_lo:[" + ",".join(str(b) for b in nl) + "]"
        if any(nh):
            s += " neg_hi:[" + ",".join(str(b) for b in nh) + "]"
    if tpl.get("clamp") and f["clamp"]:
        s += " clamp"
    if tpl.get("omod") and f["omod"]:
        s += {1: " mul:2", 2: " mul:4", 3: " div:2"}[f["omod"]]
    return s


def norm(t):
    import re

    t = re.sub(r"\s*,\s*", ", ", re.sub(r"\s+", " ", t.strip())).lower()
    return re.sub(r"^([a-z0-9_]+?)_e(32|64)\b", r"\1", t)


if __name__ == "__main__":
    T = pickle.load(open(os.path.join(os.environ["AMDREV_WORK"], "truth.pkl"), "rb"))
    tab = json.load(open(os.path.join(HERE, "vop_tables.json")))
    ents = {e["key"]: e for e in load()}
    ok = bad = nomodel = 0
    fails = collections.Counter()
    ex = {}
    for k, rows in T.items():
        tgt = ents[k]["gfx"]
        if tgt not in tab:
            continue
        gen = GEN_OF[tgt]
        for a, sec, w, t in rows:
            b = bytes.fromhex(w)
            ws = [int.from_bytes(b[i : i + 4], "little") for i in range(0, len(b), 4)]
            cls, op = classify(gen, ws[0])
            if cls is None:
                continue
            tpl = tab[tgt].get(f"{cls}|{op}")
            if tpl is None:
                nomodel += 1
                fails[(tgt, cls, op, norm(t).split()[0], "NOMODEL")] += 1
                ex.setdefault((tgt, cls, op, norm(t).split()[0], "NOMODEL"), (w, t, ""))
                continue
            got = render(gen, cls, tpl, fields(cls, ws))
            if got is not None and norm(got) == norm(t):
                ok += 1
            else:
                bad += 1
                key = (tgt, cls, op, norm(t).split()[0], "MISMATCH")
                fails[key] += 1
                ex.setdefault(key, (w, norm(t), norm(got or "")))
    print(f"reproduced {ok}, mismatched {bad}, no template {nomodel}")
    for key, n in fails.most_common(40):
        e = ex[key]
        print(f"  {n:>7} {key}")
        print(f"          llvm: {e[1][:98]}")
        print(f"          ours: {e[2][:98]}")
