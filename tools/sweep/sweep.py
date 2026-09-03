#!/usr/bin/env python3
"""Drive the grammar sweep: generate words, decode them both ways, compare.

Ghidra decodes through the compiled .sla in a real Ghidra install -- the same
path the corpus harness uses -- because a Python model of the grammar would
measure the model.  llvm-objdump 18 is the oracle, reached by wrapping the
candidate block in a minimal ELF so that every decode comes back tagged with
its offset and its length.

Usage:
  sweep.py gen   <variant> <outdir> [--rand N] [--seed S] [--chunk N]
  sweep.py truth <variant> <outdir>
  sweep.py cmp   <variant> <outdir>
"""
import os
import pickle
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "measure"))

import elfwrap  # noqa: E402
import words as W  # noqa: E402
from compare import mnem, norm  # noqa: E402

IMG = os.environ.get("AMDREV_LLVM_IMAGE", "amdrev-llvm:18")
# text, '//', address, the encoding words, then optionally a symbol name or a
# `; Warning: ...` note llvm appends for encodings it decodes but dislikes
# (unaligned register pairs, mostly).  The note is not part of the rendering.
LINE = re.compile(
    r"^\s+(.*?)\s*//\s*([0-9A-Fa-f]+):\s*((?:[0-9A-Fa-f]{8}\s*)+?)"
    r"\s*(?:<[^>]*>)?\s*(?:;.*)?$"
)


def gen(variant, outdir, n_rand, seed, chunk, mnems=None):
    os.makedirs(outdir, exist_ok=True)
    seen = {}
    order = []
    src = (
        W.focus(variant, mnems, seed=seed)
        if mnems
        else W.generate(variant, seed=seed, n_rand=n_rand)
    )
    only = os.environ.get("SWEEP_ONLY")
    for kind, tag, w0, w1 in src:
        if only and kind != only:
            continue
        k = (w0, w1)
        if k in seen:
            continue
        seen[k] = (kind, tag)
        order.append(k)
    n = 0
    for ci in range(0, len(order), chunk):
        part = order[ci : ci + chunk]
        with open(os.path.join(outdir, "c%03d.bin" % (ci // chunk)), "wb") as fh:
            for k in part:
                fh.write(W.pack(k))
        n += len(part)
    meta = [(k[0], k[1], seen[k][0], seen[k][1]) for k in order]
    pickle.dump(
        dict(variant=variant, chunk=chunk, meta=meta),
        open(os.path.join(outdir, "meta.pkl"), "wb"),
    )
    print(f"{variant}: {n} distinct candidates in {(len(order)+chunk-1)//chunk} chunks")


def _objdump(outdir, obj):
    return subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{os.path.abspath(outdir)}:/w:ro",
            IMG,
            "llvm-objdump-18",
            "-d",
            "/w/" + os.path.basename(obj),
        ],
        capture_output=True,
        text=True,
        timeout=7200,
    )


def _decode_block(outdir, code, variant, base, rows, crashed, depth=0):
    """llvm-objdump one block of slots, stepping over words that crash it.

    llvm 18 segfaults on some SDWA encodings (gfx900 7E9C1CF9/400E67ED, for
    one).  The oracle has no answer for those words, so they are recorded as
    ORACLE_CRASH and counted in neither half of the agreement figure rather
    than being silently scored as a rejection.
    """
    if not code:
        return
    obj = os.path.join(outdir, "_probe%d.o" % depth)
    elfwrap.write(obj, code, variant)
    p = _objdump(outdir, obj)
    os.remove(obj)
    last = -1
    for ln in p.stdout.splitlines():
        m = LINE.match(ln)
        if not m:
            continue
        txt, addr, ws = m.groups()
        a = int(addr, 16)
        if a % W.STRIDE:
            continue
        slot = a // W.STRIDE
        rows[base + slot] = (len(ws.split()) * 4, txt.strip())
        last = max(last, slot)
    if p.returncode == 0:
        return
    # It died: the slot after the last one it printed is the one it cannot do.
    bad = last + 1
    crashed.add(base + bad)
    _decode_block(
        outdir,
        code[(bad + 1) * W.STRIDE :],
        variant,
        base + bad + 1,
        rows,
        crashed,
        depth + 1,
    )


def truth(variant, outdir):
    """llvm-objdump every chunk; cache slot -> (length, text)."""
    chunks = sorted(f for f in os.listdir(outdir) if f.endswith(".bin"))
    for cf in chunks:
        outp = os.path.join(outdir, cf[:-4] + ".truth")
        if os.path.exists(outp):
            continue
        code = open(os.path.join(outdir, cf), "rb").read()
        rows, crashed = {}, set()
        _decode_block(outdir, code, variant, 0, rows, crashed)
        for c in crashed:
            rows[c] = (-1, "ORACLE_CRASH")
        pickle.dump(rows, open(outp, "wb"))
        print(
            f"  {cf}: {len(rows)} oracle slots, {len(crashed)} oracle crashes",
            flush=True,
        )


def cmp_chunk(variant, outdir, ci, meta, chunk):
    tp = os.path.join(outdir, "c%03d.truth" % ci)
    gp = os.path.join(outdir, "c%03d.ghidra" % ci)
    if not (os.path.exists(tp) and os.path.exists(gp)):
        return None
    truth_rows = pickle.load(open(tp, "rb"))
    grows = {}
    for ln in open(gp, errors="replace"):
        p = ln.rstrip("\n").split("\t")
        if len(p) < 3:
            continue
        grows[int(p[0])] = (len(p[1]) // 2, p[2].strip())
    out = []
    base = ci * chunk
    for i in range(len(truth_rows) and max(truth_rows) + 1 or 0):
        t = truth_rows.get(i)
        g = grows.get(i)
        idx = base + i
        if idx >= len(meta):
            break
        w0, w1, kind, tag = meta[idx]
        out.append((idx, w0, w1, kind, tag, t, g))
    return out


def classify(t, g):
    """(class, oracle mnemonic, ghidra mnemonic)."""
    if t is None:
        return "NO_ORACLE_SLOT", "", ""
    tlen, ttxt = t
    if ttxt == "ORACLE_CRASH":
        return "ORACLE_CRASH", "", ""
    rejected = ttxt.startswith(".long") or ttxt.startswith(".short")
    if g is None:
        return ("REJECT_OK" if rejected else "NO_GHIDRA_SLOT"), "", ""
    glen, gtxt = g
    if gtxt == "BADDECODE":
        return (
            ("REJECT_OK" if rejected else "GAP"),
            (mnem(ttxt) if not rejected else ""),
            "",
        )
    if rejected:
        return "OVERCLAIM", "", mnem(gtxt)
    if glen != tlen:
        return "LENGTH", mnem(ttxt), mnem(gtxt)
    tn, gn = norm(ttxt), norm(gtxt)
    if tn == gn:
        return "EXACT", mnem(ttxt), mnem(gtxt)
    if mnem(tn) == mnem(gn):
        return "OPERANDS", mnem(ttxt), mnem(gtxt)
    return "MNEMONIC", mnem(ttxt), mnem(gtxt)


if __name__ == "__main__":
    cmd, variant, outdir = sys.argv[1], sys.argv[2], sys.argv[3]
    rest = sys.argv[4:]

    def opt(name, default):
        return type(default)(rest[rest.index(name) + 1]) if name in rest else default

    if cmd == "gen":
        mn = None
        if "--mnemonics" in rest:
            mn = open(rest[rest.index("--mnemonics") + 1]).read().split()
        gen(
            variant,
            outdir,
            opt("--rand", 200000),
            opt("--seed", 1),
            opt("--chunk", 250000),
            mn,
        )
    elif cmd == "truth":
        truth(variant, outdir)
    elif cmd == "cmp":
        import collections

        m = pickle.load(open(os.path.join(outdir, "meta.pkl"), "rb"))
        meta, chunk = m["meta"], m["chunk"]
        st = collections.Counter()
        rows = []
        ci = 0
        while True:
            r = cmp_chunk(variant, outdir, ci, meta, chunk)
            if r is None:
                break
            for idx, w0, w1, kind, tag, t, g in r:
                cl, tm, gm = classify(t, g)
                st[cl] += 1
                rows.append(
                    (
                        idx,
                        w0,
                        w1,
                        kind,
                        tag,
                        cl,
                        tm,
                        gm,
                        t[1] if t else "",
                        g[1] if g else "",
                    )
                )
            ci += 1
        pickle.dump(rows, open(os.path.join(outdir, "cmp.pkl"), "wb"))
        tot = sum(st.values())
        print(variant, "total", tot)
        for k, n in st.most_common():
            print(f"  {k:16s} {n:9d}  {100.0*n/max(tot, 1):6.2f}%")
