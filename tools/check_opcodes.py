#!/usr/bin/env python3
"""Cross-check every SALU/VALU constructor's opcode against llvm-objdump.

The GFX7/GFX9/GFX10 grammars were derived from the GFX11 one by remapping
opcode numbers.  Several of those remaps are wrong -- whole encoding classes
are shifted by a constant, so the disassembler confidently prints one
instruction where the hardware executes another (GFX9 s_bfe_u32 read as
s_mul_hi_u32; GFX10 s_mov_b64 read as s_not_b32).  A wrong mnemonic is worse
than no mnemonic: an analyst reading the listing has no signal that anything
is amiss.

Input: ops_<mcpu>_<CLASS>.tsv produced by tools/probe_opcodes.sh, one line per
opcode value, holding what llvm-objdump calls that encoding.
"""
import collections
import os
import re
import sys

PROBE = os.environ.get("AMDREV_PROBE", "work/amdrev")
LANG = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "languages")
)

# grammar file set -> the mcpu whose opcode numbering it claims to implement
TARGET = {"gfx9": "gfx900", "gfx10": "gfx1030", "gfx11": "gfx1100"}
FILES = {
    "gfx9": [
        "amdgpu_gfx9_sop.sinc",
        "amdgpu_gfx9_vop.sinc",
        "amdgpu_gfx9_control.sinc",
    ],
    "gfx10": [
        "amdgpu_gfx10_sop.sinc",
        "amdgpu_gfx10_vop.sinc",
        "amdgpu_gfx10_control.sinc",
    ],
    "gfx11": ["amdgpu_sop.sinc", "amdgpu_vop.sinc", "amdgpu_control.sinc"],
}

# constructor pattern -> (encoding class, opcode field)
CLASS = [
    (r"sop1_enc=0b101111101", "SOP1", "sop1_op"),
    (r"sopc_enc=0b101111110", "SOPC", "sopc_op"),
    (r"sopp_enc=0b101111111", "SOPP", "sopp_op"),
    (r"sopk_enc=0b1011", "SOPK", "sopk_op"),
    (r"sop2_enc=0b10", "SOP2", "sop2_op"),
    (r"vop1_enc=0b0111111", "VOP1", "vop1_op"),
    (r"vopc_enc=0b0111110", "VOPC", "vopc_op"),
    (r"vop2_enc=0", "VOP2", "vop2_op"),
]


def oracle(mcpu, cls):
    t = {}
    p = os.path.join(PROBE, f"ops_{mcpu}_{cls}.tsv")
    if not os.path.exists(p):
        return t
    for ln in open(p):
        i, _, r = ln.rstrip("\n").partition("\t")
        r = r.strip()
        if r:
            t[int(i)] = re.sub(r"_e(32|64)$", "", r.split()[0])
    return t


def scan(gen):
    mcpu = TARGET[gen]
    tabs = {c: oracle(mcpu, c) for _, c, _ in CLASS}
    rows = []
    for f in FILES[gen]:
        path = os.path.join(LANG, f)
        if not os.path.exists(path):
            continue
        for n, ln in enumerate(open(path), 1):
            m = re.match(r"^:([A-Z0-9_]+)\b", ln)
            if not m:
                continue
            for pat, cls, fld in CLASS:
                if not re.search(pat, ln):
                    continue
                om = re.search(rf"{fld}=(0x[0-9A-Fa-f]+|0b[01]+|\d+)", ln)
                if not om:
                    break
                op = int(om.group(1), 0)
                want = tabs[cls].get(op)
                have = m.group(1).lower()
                have = re.sub(r"_e(32|64)$", "", have)
                rows.append((f, n, cls, op, have, want))
                break
    return rows


if __name__ == "__main__":
    bad = collections.Counter()
    for gen in sys.argv[1:] or TARGET:
        rows = scan(gen)
        mism = [r for r in rows if r[5] and r[4] != r[5]]
        print(
            f"### {gen}: {len(rows)} constructors checked, {len(mism)} disagree "
            f"with llvm-objdump on {TARGET[gen]}"
        )
        for f, n, cls, op, have, want in mism:
            print(f"  {f}:{n} {cls} op=0x{op:X}  grammar={have}  llvm={want}")
            bad[gen] += 1
        nover = [r for r in rows if not r[5]]
        print(f"  ({len(nover)} constructors sit on an opcode llvm rejects)")


def fix(gen, apply=False):
    """Repair opcode constraints against the oracle.

    Two cases, treated differently on purpose:

      * the mnemonic exists at a DIFFERENT opcode on this target -- a remap
        error.  Move the constraint; semantics are preserved.
      * the mnemonic does not exist on this target at all.  The constructor is
        DELETED rather than relabelled: renaming it to whatever llvm calls
        that opcode would keep the old (wrong) p-code under a new name, which
        is exactly the confident-but-wrong outcome this audit is about.
        An honest gap is better; the deletions are listed below.
    """
    mcpu = TARGET[gen]
    tabs = {c: oracle(mcpu, c) for _, c, _ in CLASS}
    rev = {c: {} for c in tabs}
    for c, t in tabs.items():
        for op, nm in t.items():
            rev[c].setdefault(nm, op)
    moved, dropped = [], []
    for f in FILES[gen]:
        path = os.path.join(LANG, f)
        if not os.path.exists(path):
            continue
        L = open(path).read().split("\n")
        out, i = [], 0
        while i < len(L):
            ln = L[i]
            m = re.match(r"^:([A-Z0-9_]+)\b", ln)
            cls = fld = None
            if m:
                for pat, c, fl in CLASS:
                    if re.search(pat, ln):
                        cls, fld = c, fl
                        break
            if not cls:
                out.append(ln)
                i += 1
                continue
            om = re.search(rf"{fld}=(0x[0-9A-Fa-f]+|0b[01]+|\d+)", ln)
            have = re.sub(r"_e(32|64)$", "", m.group(1).lower())
            if not om or tabs[cls].get(int(om.group(1), 0)) == have:
                out.append(ln)
                i += 1
                continue
            probed = tabs[cls].get(int(om.group(1), 0))
            if probed is None:
                # llvm rejected the bare probe -- e.g. a VOP2 form that always
                # carries a trailing 32-bit literal.  Absence of a name here is
                # not evidence of absence of the instruction; leave it alone.
                out.append(ln)
                i += 1
                continue
            want = rev[cls].get(have)
            if want is not None:
                new = re.sub(
                    rf"{fld}=(0x[0-9A-Fa-f]+|0b[01]+|\d+)",
                    f"{fld}=0x{want:X}",
                    ln,
                    count=1,
                )
                moved.append((f, have, int(om.group(1), 0), want))
                out.append(new)
                i += 1
                continue
            depth = ln.count("{") - ln.count("}")
            i += 1
            while i < len(L) and depth > 0:
                depth += L[i].count("{") - L[i].count("}")
                i += 1
            dropped.append(
                (f, have, int(om.group(1), 0), tabs[cls].get(int(om.group(1), 0)))
            )
        if apply:
            open(path, "w").write("\n".join(out))
    return moved, dropped


# --------------------------------------------------------------------------
# VOP3 is checked separately: its opcode is a 10-bit field in the first word
# and the probe has to supply a valid second word, so it does not fit the
# single-word table above.
# --------------------------------------------------------------------------
VOP3_ENC = {"gfx9": "0b110100", "gfx10": "0b110101", "gfx11": "0b110101"}
VOP3_PROBE = {
    "gfx9": "ops2_gfx900_vop3_9.tsv",
    "gfx10": "ops2_gfx1030_vop3_10.tsv",
    "gfx11": "ops2_gfx1100_vop3_10.tsv",
}


def vop3_oracle(gen):
    t = {}
    p = os.path.join(PROBE, VOP3_PROBE[gen])
    if not os.path.exists(p):
        return t
    for ln in open(p):
        i, _, r = ln.rstrip("\n").partition("\t")
        r = r.strip()
        if r:
            t[int(i)] = re.sub(r"_e(32|64)$", "", r.split()[0])
    return t


def vop3_scan(gen, apply=False):
    tab = vop3_oracle(gen)
    rev = {}
    for op, nm in tab.items():
        rev.setdefault(nm, op)
    enc = VOP3_ENC[gen]
    moved, wrong = [], []
    for f in FILES[gen]:
        path = os.path.join(LANG, f)
        if not os.path.exists(path):
            continue
        L = open(path).read().split("\n")
        for i, ln in enumerate(L):
            m = re.match(r"^:([A-Z0-9_]+)\b", ln)
            if not m or f"vop3w0_enc={enc}" not in ln:
                continue
            om = re.search(r"vop3w0_op=(0x[0-9A-Fa-f]+|\d+)", ln)
            if not om:
                continue
            op = int(om.group(1), 0)
            have = re.sub(r"_e(32|64)$", "", m.group(1).lower())
            got = tab.get(op)
            if got == have:
                continue
            want = rev.get(have)
            if want is not None:
                L[i] = re.sub(
                    r"vop3w0_op=(0x[0-9A-Fa-f]+|\d+)",
                    f"vop3w0_op=0x{want:04X}",
                    ln,
                    count=1,
                )
                moved.append((f, have, op, want, got))
            else:
                wrong.append((f, have, op, got))
        if apply:
            open(path, "w").write("\n".join(L))
    return moved, wrong
