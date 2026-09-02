#!/usr/bin/env python3
"""Split the FLAT encoding into its three address-space segments.

The FLAT encoding covers three different address spaces, selected by a two-bit
SEG field: FLAT (0), SCRATCH (1) and GLOBAL (2).  The grammar declared that
field at the wrong bit position for GFX7-GFX10 and then never constrained it
anywhere, so every one of the three decoded as GLOBAL.  `flat_load_ubyte`
-- which may touch LDS or scratch as well as memory -- read as
`global_load_ubyte`, and an analyst tracing an out-of-bounds access would have
been looking at the wrong address space entirely.

Bit positions and the "no scalar base" saddr encoding were probed by
assembling flat/global/scratch loads with llvm-mc on each target:

  GFX9  / GFX10   SEG = word0[15:14]     saddr==off is 0x7F / 0x7D
  GFX11           SEG = word0[17:16]     saddr==off is 0x7C

Operand forms, as llvm-objdump renders them:

  flat_load_dword    v1, v[2:3]                 (no saddr operand at all)
  global_load_dword  v1, v[2:3], off            (saddr == off: 64-bit vaddr)
  global_load_dword  v1, v0, s[0:1]             (saddr given: 32-bit vaddr)
  scratch_load_dword v1, v2, off
"""
import os
import re

LANG = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "languages")
)

# file -> (seg field, flat, scratch, global, saddr "off" index, naming style)
GEN = {
    "amdgpu_gfx9_memory.sinc": ("flat_seg9", 0, 1, 2, 0x7F, "legacy"),
    "amdgpu_gfx7_memory.sinc": ("flat_seg9", 0, 1, 2, 0x7F, "legacy"),
    "amdgpu_gfx10_memory.sinc": ("flat_seg9", 0, 1, 2, 0x7D, "legacy"),
    "amdgpu_memory.sinc": ("flat_seg", 0, 1, 2, 0x7C, "gfx11"),
}


def variants(name, style):
    """FLAT / SCRATCH / GLOBAL spellings of one opcode."""
    base = re.sub(r"^(GLOBAL|FLAT|SCRATCH)_", "", name)
    return {
        "flat": "FLAT_" + base,
        "scratch": "SCRATCH_" + base,
        "global": "GLOBAL_" + base,
    }


def split(path, cfg):
    seg, s_flat, s_scr, s_glb, off_idx, style = cfg
    L = open(path).read().split("\n")
    out, i, n = [], 0, 0
    while i < len(L):
        ln = L[i]
        m = re.match(r"^:((?:GLOBAL|FLAT|SCRATCH)_[A-Z0-9_]+) (.*?) is (.*?)\{$", ln)
        if not m or "flat_enc=0b110111" not in ln:
            out.append(ln)
            i += 1
            continue
        name, disp, pat = m.groups()
        depth = ln.count("{") - ln.count("}")
        body = []
        i += 1
        while i < len(L) and depth > 0:
            depth += L[i].count("{") - L[i].count("}")
            body.append(L[i])
            i += 1
        body = "\n".join(body)
        ops = [o.strip() for o in disp.split(",")]
        # drop the saddr and the raw offset operand from the display; they are
        # re-added per segment, and the offset becomes a suffix.
        ops = [o for o in ops if o not in ("flat_saddr", "flat_offset")]
        dst = ops[0] if ops else ""
        rest = ops[1:]

        # the vaddr operand is the one naming flat_vaddr
        def swap(seq, a, b):
            return [b if o == a else o for o in seq]

        v = variants(name, style)
        pat = pat.rstrip()
        # strip a bare `flat_offset &` term; the suffix table supplies it
        pat = re.sub(r"&\s*flat_offset\b(?!_)", "", pat)
        pat = re.sub(r"\s+", " ", pat).replace("& ;", ";")
        blocks = []
        # ---- FLAT: 64-bit vaddr, no scalar base --------------------------
        d = swap([dst] + rest, "flat_vaddr", "flat_vaddr_64")
        blocks.append(
            (
                v["flat"],
                ", ".join(d) + "^flat_off",
                f"{pat} & {seg}={s_flat} & flat_off",
                ["flat_vaddr_64" if "flat_vaddr" in disp else None],
            )
        )
        # ---- GLOBAL, saddr == off ---------------------------------------
        d = swap([dst] + rest, "flat_vaddr", "flat_vaddr_64") + ['"off"']
        blocks.append(
            (
                v["global"],
                ", ".join(d) + "^flat_off",
                f"{pat} & {seg}={s_glb} & flat_saddr_raw={off_idx} & flat_off",
                ["flat_vaddr_64"],
            )
        )
        # ---- GLOBAL, scalar base supplied -------------------------------
        d = [dst] + rest + ["flat_saddr_64"]
        blocks.append(
            (
                v["global"],
                ", ".join(d) + "^flat_off",
                f"{pat} & {seg}={s_glb} & flat_saddr_raw!={off_idx} & flat_saddr_64 & flat_off",
                [],
            )
        )
        # ---- SCRATCH, saddr == off --------------------------------------
        d = [dst] + rest + ['"off"']
        blocks.append(
            (
                v["scratch"],
                ", ".join(d) + "^flat_off",
                f"{pat} & {seg}={s_scr} & flat_saddr_raw={off_idx} & flat_off",
                [],
            )
        )
        for nm, dd, pp, extra in blocks:
            b = body
            for e in extra:
                if e:
                    b = re.sub(r"\bflat_vaddr\b(?!_)", e, b)
            head = f":{nm} {dd} is {pp}{{"
            head = re.sub(r"\s+", " ", head).replace(" ;", " ;")
            out.append(head)
            out.append(b)
        n += 1
    open(path, "w").write("\n".join(out))
    return n


if __name__ == "__main__":
    for f, cfg in GEN.items():
        p = os.path.join(LANG, f)
        if os.path.exists(p):
            print(f, split(p, cfg), "FLAT opcodes split into three segments")
