#!/usr/bin/env python3
"""Parse llvm-objdump AMDGPU disassembly into (addr, raw_bytes_hex, text).

llvm-objdump prints the encoding after the text as a `// ADDR: WORD WORD`
comment.  The words are the little-endian dwords as stored in memory, so a
byte-level key that lines up with Ghidra's dump is available directly and we
never have to trust either tool's addressing.
"""
import os
import re
import subprocess
import sys

IMG = os.environ.get("AMDREV_LLVM_IMAGE", "amdrev-llvm:18")
REPO = os.environ.get("AMDGPU_REPO", os.getcwd())

# text, then '//', then addr, then one or more 8-hex-digit words.
# The `s_delay_alu` rendering runs straight into the `//` with no space.
LINE = re.compile(
    r"^\s+(.*?)\s*//\s*([0-9A-Fa-f]+):\s*((?:[0-9A-Fa-f]{8}\s*)+?)\s*(<[^>]*>)?\s*$"
)


def objdump(path, mcpu=None, extra=()):
    ap = os.path.abspath(path)
    cmd = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{os.path.dirname(ap)}:/w:ro",
        IMG,
        "llvm-objdump-18",
        "-d",
        *extra,
    ]
    if mcpu:
        cmd.append(f"--mcpu={mcpu}")
    cmd.append("/w/" + os.path.basename(ap))
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=1200)
    return p.stdout, p.stderr


def parse(text):
    out = []
    sec = None
    for ln in text.splitlines():
        m = re.match(r"Disassembly of section (\S+):", ln)
        if m:
            sec = m.group(1).rstrip(":")
            continue
        m = LINE.match(ln)
        if not m:
            continue
        txt, addr, words, _sym = m.groups()
        ws = words.split()
        try:
            raw = b"".join(int(w, 16).to_bytes(4, "little") for w in ws)
        except ValueError:
            continue
        out.append((int(addr, 16), sec, raw.hex(), txt.strip()))
    return out


def truth(path, mcpu=None):
    so, se = objdump(path, mcpu)
    return parse(so), se


if __name__ == "__main__":
    rows, err = truth(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    for a, s, w, t in rows:
        print(f"{a:08x}\t{s}\t{w}\t{t}")
    if err.strip():
        print("STDERR:", err.strip()[:400], file=sys.stderr)
