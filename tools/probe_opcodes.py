#!/usr/bin/env python3
"""Ask llvm-objdump what each opcode of an encoding class means.

Why this exists
---------------
The per-generation VOP tables were originally produced by copying the GFX11
grammar and remapping opcode numbers by hand, which is how 95 opcodes came to
name a different instruction than they encode.  Every opcode this pass adds or
corrects is read off the oracle instead, one encoding at a time.

Method
------
A probe word is planted at a known address inside a synthetic AMD GPU code
object whose ELF header (and therefore `e_flags`, and therefore the subtarget
llvm-objdump selects) is copied verbatim from a real corpus object for that
target.  Probes are spaced STRIDE bytes apart, far wider than the longest
instruction, and a probe's answer is accepted only when llvm-objdump reports
a decode **at exactly that address whose first dword is the probe word**.

That address check is the whole point.  Disassembling a dense stream is much
faster, but an encoding that swallows the following word -- a 32-bit literal,
DPP, SDWA -- shifts every later answer by one slot, and the resulting opcode
table is wrong in exactly the places that matter while looking perfectly
plausible.  Probes whose address is missing from the output are reported as
unresolved rather than guessed.
"""
from __future__ import annotations

import os
import re
import struct
import subprocess
import sys

IMG = os.environ.get("AMDREV_LLVM_IMAGE", "amdrev-llvm:18")
WORK = os.environ.get("AMD2VEC_PROBE", "work/amd2vec-probe")
STRIDE = 32  # bytes per probe slot; longest AMD GPU instruction is 12


# One real corpus object per target, used only for its ELF header.
def header_donor(repo, target):
    """A real corpus object for `target`, used only for its ELF header."""
    tsv = os.path.join(os.environ["AMDREV_WORK"], "work.tsv")
    for ln in open(tsv):
        k, v, g, p = ln.rstrip("\n").split("\t")
        if g == target:
            return p
    raise SystemExit(f"no corpus object for {target}")


def build_object(donor, words, out):
    """Synthesise a code object carrying `words`, with the donor's ELF header.

    Only e_ident/e_machine/e_flags matter to llvm-objdump's subtarget choice;
    they are copied byte-for-byte from a real object for the target rather
    than reconstructed, so the subtarget cannot be got wrong here.
    """
    hdr = open(donor, "rb").read(64)
    assert hdr[:4] == b"\x7fELF" and hdr[4] == 2, "ELF64 expected"
    (e_machine,) = struct.unpack_from("<H", hdr, 18)
    (e_flags,) = struct.unpack_from("<I", hdr, 48)
    text = b"".join(struct.pack("<I", w) for w in words)

    EHSZ, SHSZ = 64, 64
    shstr = b"\0.text\0.shstrtab\0"
    text_off = EHSZ
    shstr_off = text_off + len(text)
    sh_off = (shstr_off + len(shstr) + 15) & ~15
    eh = bytearray(64)
    eh[0:16] = b"\x7fELF\x02\x01\x01\x40" + b"\0" * 8  # ELFOSABI_AMDGPU_HSA = 0x40
    eh[0:16] = hdr[0:16]
    struct.pack_into("<H", eh, 16, 1)  # ET_REL
    struct.pack_into("<H", eh, 18, e_machine)
    struct.pack_into("<I", eh, 20, 1)
    struct.pack_into("<Q", eh, 40, sh_off)  # e_shoff
    struct.pack_into("<I", eh, 48, e_flags)
    struct.pack_into("<H", eh, 52, EHSZ)
    struct.pack_into("<H", eh, 58, SHSZ)
    struct.pack_into("<H", eh, 60, 3)  # e_shnum
    struct.pack_into("<H", eh, 62, 2)  # e_shstrndx

    def sh(name, typ, flags, off, size, entsize=0, align=1):
        s = bytearray(64)
        struct.pack_into("<I", s, 0, name)
        struct.pack_into("<I", s, 4, typ)
        struct.pack_into("<Q", s, 8, flags)
        struct.pack_into("<Q", s, 16, 0)
        struct.pack_into("<Q", s, 24, off)
        struct.pack_into("<Q", s, 32, size)
        struct.pack_into("<Q", s, 48, align)
        struct.pack_into("<Q", s, 56, entsize)
        return bytes(s)

    body = bytes(eh) + text + shstr
    body += b"\0" * (sh_off - len(body))
    body += sh(0, 0, 0, 0, 0)
    body += sh(1, 1, 0x6, text_off, len(text), align=4)  # .text ALLOC|EXECINSTR
    body += sh(7, 3, 0, shstr_off, len(shstr))  # .shstrtab
    open(out, "wb").write(body)


LINE = re.compile(
    r"^\s+(.*?)\s*//\s*([0-9A-Fa-f]+):\s*((?:[0-9A-Fa-f]{8}\s*)+?)\s*(<[^>]*>)?\s*$"
)


def disassemble(path):
    ap = os.path.abspath(path)
    p = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{os.path.dirname(ap)}:/w:ro",
            IMG,
            "llvm-objdump-18",
            "-d",
            "/w/" + os.path.basename(ap),
        ],
        capture_output=True,
        text=True,
        timeout=900,
    )
    out = {}
    for ln in p.stdout.splitlines():
        m = LINE.match(ln)
        if not m:
            continue
        txt, addr, words, _ = m.groups()
        ws = [int(w, 16) for w in words.split()]
        out[int(addr, 16)] = (ws, txt.strip())
    return out, p.stderr


def probe(target, probes, repo="."):
    """probes: list of (tag, [word, ...]).  Returns {tag: text or None}."""
    donor = header_donor(repo, target)
    words, index = [], {}
    for tag, ws in probes:
        index[len(words) * 4] = (tag, ws)
        words += list(ws) + [0] * (STRIDE // 4 - len(ws))
    os.makedirs(WORK, exist_ok=True)
    obj = os.path.join(WORK, f"probe_{target}.o")
    build_object(donor, words, obj)
    dis, err = disassemble(obj)
    res = {}
    for off, (tag, ws) in index.items():
        got = dis.get(off)
        # Accept only a decode AT the probe address whose leading dword is the
        # probe word: anything else means a neighbour swallowed it.
        res[tag] = (got[1], len(got[0])) if got and got[0][0] == ws[0] else None
    return res, err


if __name__ == "__main__":
    target = sys.argv[1]
    ps = []
    for ln in sys.stdin:
        ln = ln.split("#")[0].strip()
        if not ln:
            continue
        tag, *ws = ln.split()
        ps.append((tag, [int(w, 16) for w in ws]))
    res, err = probe(target, ps)
    for tag, _ in ps:
        print(f'{tag}\t{res[tag][0] if res[tag] else "?"}')
    if err.strip():
        print("STDERR:", err.strip()[:300], file=sys.stderr)
