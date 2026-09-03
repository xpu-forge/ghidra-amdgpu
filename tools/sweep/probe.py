#!/usr/bin/env python3
"""Decode a hand-built list of words both ways and print them side by side.

Used to pin down what a single bit or field means before changing the grammar:
the answer comes from llvm-objdump and from the compiled .sla.

  probe.py <variant> <<< "w0 w1  label"   (one per line, hex, label optional)
"""
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "measure"))
import elfwrap  # noqa: E402
import words as W  # noqa: E402
from sweep import LINE  # noqa: E402

IMG = os.environ.get("AMDREV_LLVM_IMAGE", "amdrev-llvm:18")


def run(variant, pairs, workdir=None):
    """pairs: [(w0, w1, label)] -> [(label, w0, w1, llvm_text, ghidra_text)]"""
    tmp = workdir or tempfile.mkdtemp(
        prefix="probe",
        dir=os.environ.get("AMDREV_SWEEP_TMP", "work/amdsweep"),
    )
    os.makedirs(tmp, exist_ok=True)
    code = b"".join(struct.pack("<IIII", a, b, W.NOP, W.NOP) for a, b, _ in pairs)
    binp = os.path.join(tmp, "probe.bin")
    open(binp, "wb").write(code)
    elfwrap.write(os.path.join(tmp, "probe.o"), code, variant)
    p = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{os.path.abspath(tmp)}:/w:ro",
            IMG,
            "llvm-objdump-18",
            "-d",
            "/w/probe.o",
        ],
        capture_output=True,
        text=True,
    )
    llvm = {}
    for ln in p.stdout.splitlines():
        m = LINE.match(ln)
        if not m:
            continue
        txt, addr, ws = m.groups()
        a = int(addr, 16)
        if a % W.STRIDE == 0:
            llvm[a // W.STRIDE] = txt.strip()
    out = os.path.join(tmp, "probe.ghidra")
    if os.path.exists(out):
        os.remove(out)
    subprocess.run(
        [os.path.join(HERE, "run_ghidra_sweep.sh"), binp, variant],
        capture_output=True,
        text=True,
    )
    gh = {}
    for ln in open(out, errors="replace"):
        f = ln.rstrip("\n").split("\t")
        if len(f) >= 3:
            gh[int(f[0])] = f[2].strip()
    return [
        (lab, a, b, llvm.get(i, "<none>"), gh.get(i, "<none>"))
        for i, (a, b, lab) in enumerate(pairs)
    ]


if __name__ == "__main__":
    pairs = []
    for ln in sys.stdin:
        f = ln.split()
        if len(f) < 2:
            continue
        pairs.append((int(f[0], 16), int(f[1], 16), " ".join(f[2:])))
    for lab, a, b, lt, gt in run(sys.argv[1], pairs):
        mark = (
            "  " if lt.lower().replace(" ", "") == gt.lower().replace(" ", "") else "!!"
        )
        print(f"{mark} {a:08x} {b:08x} {lab:28s} llvm={lt!r:60s} ghidra={gt!r}")
