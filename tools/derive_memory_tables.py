#!/usr/bin/env python3
"""Read the AMD GPU memory-instruction encodings out of llvm-18, exhaustively.

This is the provenance for data/languages/amdgpu*_memory.sinc: every opcode
number, operand order, register width, offset width and signedness, and
modifier spelling in those files came out of here.  Nothing is carried across
generations -- the GFX7/GFX9/GFX10
grammars in this repository were originally produced by copying the GFX11 one
and remapping opcode numbers, which is how three different DS opcode field
positions ended up in one place.

Method.  For each encoding class and each subtarget, synthesise one 64-bit (or
32-bit) instruction per opcode value with distinctive operand fields
(vaddr=v17, data0=v34, data1=v51, vdst=v68, saddr=s51, srsrc=s[8:11],
soffset=inline 0) and hand it to `llvm-mc -disassemble`.  Two things make that
harder than it sounds:

  * llvm rejects an encoding whose *unused* operand fields are non-zero, so a
    single probe word cannot reach every opcode.  Each sweep is repeated with
    progressively fewer fields populated and the richest probe that decodes
    wins.
  * when an 8-byte decode fails, llvm-mc retries at the second dword and
    prints whatever THAT happens to decode to.  Batched input therefore
    silently shifts by a line; every rejected DS encoding came back as
    `v_mul_f16_e32`, the retry decode of the probe word.  Each candidate is
    run on its own and counts as decoded only if llvm raised no warning at
    column 1.

GFX7 is different: LLVM ships no AMDGPU disassembler for pre-GCN3.  It does
ship an assembler, so the GFX8 renderings are assembled for gfx700 and the
encodings read back -- the same tables from the other side.  That is evidence,
but it cannot produce an accuracy figure, because there is no gfx700
disassembly to compare a listing against.

Writes ds_table.json, ds_off.json, flat_table2.json, mubuf_table.json,
smem_table.json, soffset_map.json and gfx7_tables.json into $AMDMEM_TABLES.
"""
import json
import os
import re
import subprocess
import tempfile

IMG = os.environ.get("AMDREV_LLVM_IMAGE", "amdrev-llvm:18")
OUT = os.environ.get("AMDMEM_TABLES", os.path.join(os.getcwd(), "memtables"))

ADDR, D0, D1, VDST = 0x11, 0x22, 0x33, 0x44
SADDR, SRSRC, SOFF0 = 0x33, 2, 128

RUNNER = r"""#!/bin/bash
one() {
  idx=${1%% *}; rest=${1#* }
  out=$(printf '%s\n' "$rest" | llvm-mc-18 -arch=amdgcn -mcpu="$MCPU" -disassemble \
        2>/tmp/e.$idx | grep -v '^[[:space:]]*\.' | head -1)
  if grep -q ':1:1: warning' /tmp/e.$idx; then out=""; fi
  rm -f /tmp/e.$idx
  printf '%s\t%s\n' "$idx" "$out"
}
export -f one
export MCPU="$2"
xargs -a "$1" -d'\n' -P "${3:-16}" -I{} bash -c 'one "$@"' _ {}
"""


def decode_many(mcpu, cands, jobs=16):
    """cands: {key: (word, ...)} -> {key: rendering or ''}"""
    d = tempfile.mkdtemp(prefix="amdmem.")
    keys = list(cands)
    with open(os.path.join(d, "in.txt"), "w") as fh:
        for i, k in enumerate(keys):
            b = b"".join(w.to_bytes(4, "little") for w in cands[k])
            fh.write("%d %s\n" % (i, " ".join("0x%02x" % x for x in b)))
    with open(os.path.join(d, "run.sh"), "w") as fh:
        fh.write(RUNNER)
    os.chmod(os.path.join(d, "run.sh"), 0o755)
    p = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            "%s:/w:ro" % d,
            IMG,
            "bash",
            "/w/run.sh",
            "/w/in.txt",
            mcpu,
            str(jobs),
        ],
        capture_output=True,
        text=True,
        timeout=7200,
    )
    out = {k: "" for k in keys}
    for ln in p.stdout.splitlines():
        if "\t" in ln:
            i, txt = ln.split("\t", 1)
            out[keys[int(i)]] = txt.strip()
    return out


def assemble(mcpu, lines):
    p = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            IMG,
            "llvm-mc-18",
            "-arch=amdgcn",
            "-mcpu=%s" % mcpu,
            "-show-encoding",
        ],
        input="\n".join(lines) + "\n",
        capture_output=True,
        text=True,
        timeout=1800,
    )
    out = {}
    for ln in p.stdout.splitlines():
        m = re.match(r"\s*(.*?)\s*;\s*encoding:\s*\[(.*)\]\s*$", ln)
        if m:
            out[m.group(1)] = bytes(
                int(x, 16) for x in m.group(2).replace(" ", "").split(",")
            )
    return out


# --------------------------------------------------------------------- DS
DS_SHIFT = {
    "gfx803": 17,
    "gfx900": 17,
    "gfx90a": 17,
    "gfx942": 17,
    "gfx1030": 18,
    "gfx1100": 18,
}
DS_PATTERNS = [
    (D1, D0, VDST),
    (0, D0, VDST),
    (D1, D0, 0),
    (0, 0, VDST),
    (0, D0, 0),
    (0, 0, 0),
]


def ds_sweep(mcpu, off0=0, off1=0):
    sh = DS_SHIFT[mcpu]
    got = {}
    for d1, d0, vd in DS_PATTERNS:
        c = {
            op: (
                (0b110110 << 26) | (op << sh) | (off1 << 8) | off0,
                (vd << 24) | (d1 << 16) | (d0 << 8) | ADDR,
            )
            for op in range(256)
            if op not in got
        }
        if not c:
            break
        for op, txt in decode_many(mcpu, c).items():
            if txt:
                got[op] = txt
    return got


# ------------------------------------------------------- FLAT/GLOBAL/SCRATCH
FLAT_NOSA = {
    "gfx803": 0x7F,
    "gfx900": 0x7F,
    "gfx90a": 0x7F,
    "gfx942": 0x7F,
    "gfx1030": 0x7D,
    "gfx1100": 0x7C,
}
FLAT_LAY = {
    "gfx803": (14, 18),
    "gfx900": (14, 18),
    "gfx90a": (14, 18),
    "gfx942": (14, 18),
    "gfx1030": (14, 18),
    "gfx1100": (16, 18),
}
FLAT_GLC = {
    "gfx803": 16,
    "gfx900": 16,
    "gfx90a": 16,
    "gfx942": 16,
    "gfx1030": 16,
    "gfx1100": 14,
}


def flat_sweep(mcpu):
    """Sweep (GLC, segment, opcode).  GLC matters because an atomic with GLC=1
    returns the old value and gains a destination operand; segment 0 (FLAT) on
    GFX9 requires SADDR==0 rather than the "no scalar base" marker, which is
    why a sweep over the marker alone finds no flat_* instructions there."""
    segsh, opsh = FLAT_LAY[mcpu]
    ns = FLAT_NOSA[mcpu]
    got = {}
    pats = [
        (D0, VDST, SADDR),
        (D0, VDST, ns),
        (D0, VDST, 0),
        (0, VDST, SADDR),
        (0, VDST, ns),
        (0, VDST, 0),
        (D0, 0, SADDR),
        (D0, 0, ns),
        (D0, 0, 0),
        (0, 0, SADDR),
        (0, 0, ns),
        (0, 0, 0),
    ]
    for glc in (0, 1):
        for dat, vd, sa in pats:
            c = {}
            for seg in range(4):
                for op in range(128):
                    if (glc, seg, op) in got:
                        continue
                    c[(glc, seg, op)] = (
                        (0b110111 << 26)
                        | (op << opsh)
                        | (seg << segsh)
                        | (glc << FLAT_GLC[mcpu]),
                        (vd << 24) | (sa << 16) | (dat << 8) | ADDR,
                    )
            if not c:
                continue
            for k, txt in decode_many(mcpu, c).items():
                if txt:
                    got[k] = txt
    return got


# ------------------------------------------------------------------ MUBUF
def mubuf_sweep(mcpu):
    got = {}
    for oe, ie, vd, va in [
        (1, 0, D0, ADDR),
        (0, 0, D0, ADDR),
        (1, 0, D0, 0),
        (0, 0, D0, 0),
        (1, 0, 0, ADDR),
        (0, 0, 0, 0),
    ]:
        c = {
            op: (
                (0b111000 << 26) | (op << 18) | (oe << 12) | (ie << 13),
                (SOFF0 << 24) | (SRSRC << 16) | (vd << 8) | va,
            )
            for op in range(256)
            if op not in got
        }
        if not c:
            break
        for op, txt in decode_many(mcpu, c).items():
            if txt:
                got[op] = txt
    return got


def soffset_map(mcpu):
    """The 8-bit MUBUF SOFFSET is an ordinary SALU source, so it can be an
    inline constant; "0" is encoding 128, which is what every buffer
    instruction in the corpus uses.  Read the whole map off one opcode."""
    op = 0x1B if mcpu == "gfx1100" else 0x1D
    c = {
        s: (
            (0b111000 << 26) | (op << 18) | (1 << 12),
            (s << 24) | (SRSRC << 16) | (D0 << 8) | ADDR,
        )
        for s in range(256)
    }
    out = {}
    for s, t in decode_many(mcpu, c).items():
        if not t:
            continue
        f = t.split(",")
        out[s] = f[3].strip().split(" ")[0] if len(f) > 3 else t
    return out


# ------------------------------------------------------------------- SMEM
def smem_sweep(mcpu):
    enc = 0b110000 if mcpu in ("gfx803", "gfx900", "gfx90a", "gfx942") else 0b111101
    got = {}
    for imm, w1 in ((1, 0x24), (0, 0x24), (1, 0), (0, 0)):
        c = {
            op: ((enc << 26) | (op << 18) | (imm << 17) | (0x08 << 6) | 0x02, w1)
            for op in range(256)
            if op not in got
        }
        if not c:
            break
        for op, txt in decode_many(mcpu, c).items():
            if txt:
                got[op] = txt
    return got


# ------------------------------------------------------------------- GFX7
def gfx7_tables(ds803, fl803, mb803, sm803):
    texts = sorted(
        set(
            list(ds803.values())
            + list(fl803.values())
            + list(mb803.values())
            + list(sm803.values())
        )
    )
    got = assemble("gfx700", texts)
    out = {"ds": {}, "flat": {}, "mubuf": {}, "smrd": {}}
    for txt, b in got.items():
        w0 = int.from_bytes(b[:4], "little")
        if (w0 >> 26) & 0x3F == 0b110110:
            out["ds"][str((w0 >> 18) & 0xFF)] = txt
        elif (w0 >> 26) & 0x3F == 0b110111:
            out["flat"]["0,0,%d" % ((w0 >> 18) & 0x7F)] = txt
        elif (w0 >> 26) & 0x3F == 0b111000:
            out["mubuf"][str((w0 >> 18) & 0x7F)] = txt
        elif (w0 >> 27) & 0x1F == 0b11000:
            out["smrd"][str((w0 >> 22) & 0x1F)] = txt
    return out


def main():
    os.makedirs(OUT, exist_ok=True)
    cpus = list(DS_SHIFT)
    ds = {m: {str(k): v for k, v in sorted(ds_sweep(m).items())} for m in cpus}
    # a second DS sweep with non-zero offsets, to see which opcodes render the
    # paired offset0/offset1 form rather than a single offset
    dsoff = {m: {str(k): v for k, v in sorted(ds_sweep(m, 5, 7).items())} for m in cpus}
    flat = {
        m: {"%d,%d,%d" % k: v for k, v in sorted(flat_sweep(m).items())} for m in cpus
    }
    mubuf = {m: {str(k): v for k, v in sorted(mubuf_sweep(m).items())} for m in cpus}
    smem = {m: {str(k): v for k, v in sorted(smem_sweep(m).items())} for m in cpus}
    soff = {m: {str(k): v for k, v in sorted(soffset_map(m).items())} for m in cpus}
    g7 = gfx7_tables(ds["gfx803"], flat["gfx803"], mubuf["gfx803"], smem["gfx803"])
    for name, obj in (
        ("ds_table", ds),
        ("ds_off", dsoff),
        ("flat_table2", flat),
        ("mubuf_table", mubuf),
        ("smem_table", smem),
        ("soffset_map", soff),
        ("gfx7_tables", g7),
    ):
        json.dump(obj, open(os.path.join(OUT, name + ".json"), "w"), indent=0)
        print("%-16s %d groups" % (name, len(obj)))


if __name__ == "__main__":
    main()
