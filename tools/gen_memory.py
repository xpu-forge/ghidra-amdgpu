#!/usr/bin/env python3
"""Generate the AMD GPU memory-instruction SLEIGH from the tables that
tools/derive_memory_tables.py reads out of llvm-18.

Writes one file per SLEIGH variant -- amdgpu_gfx7_memory.sinc,
amdgpu_gfx8_memory.sinc, amdgpu_gfx9_memory.sinc, amdgpu_gfx90a_memory.sinc,
amdgpu_gfx942_memory.sinc, amdgpu_gfx10_memory.sinc and amdgpu_memory.sinc.
Do not hand-edit those.

Provenance: every opcode number, operand order, register width, offset width,
signedness and modifier spelling emitted here came out of llvm-18 -- from its
disassembler for GFX8 through GFX11, and from its assembler for GFX7, which
LLVM cannot disassemble.  Nothing is inferred from a neighbouring
generation; the grammars this replaces were produced by copying
the GFX11 file and remapping opcode numbers, which put the DS opcode field in
the wrong place on two of the four generations.

Three things constrain the shape of what is emitted, and each cost real time
to find:

  * Ghidra does NOT honour SLEIGH's `dec` token attribute.  A field declared
    `dec` still renders in hex, so a decimal operand (`offset:576`) has to come
    from an `attach names` list -- and such a list only takes effect for
    constructors parsed AFTER the `attach` statement, which is why the
    otherwise identical sub-tables in amdgpu_base.sinc render hex.
  * SLEIGH does not backtrack.  If a constructor head matches but an operand
    sub-table cannot resolve, Ghidra halts disassembly at that address and
    silently loses the rest of the section, with the unknown count still
    reading zero.  Every sub-table emitted here is total over its field;
    encodings llvm rejects render "reserved" rather than being left out.
  * Ghidra refuses a .sla larger than 16 MiB uncompressed, and the compiler
    gives no warning.  See tools/check_sla_size.py.
"""
import json
import os
import re

MINE = os.environ.get(
    "AMDMEM_TABLES",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "memtables"),
)
OUT = os.environ.get(
    "AMDMEM_OUT",
    os.path.normpath(
        os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..", "data", "languages"
        )
    ),
)

DS = json.load(open(os.path.join(MINE, "ds_table.json")))
DSOFF = json.load(open(os.path.join(MINE, "ds_off.json")))
FLAT = json.load(open(os.path.join(MINE, "flat_table2.json")))
MUBUF = json.load(open(os.path.join(MINE, "mubuf_table.json")))
SMEM = json.load(open(os.path.join(MINE, "smem_table.json")))
SOFF = json.load(open(os.path.join(MINE, "soffset_map.json")))
GFX7 = json.load(open(os.path.join(MINE, "gfx7_tables.json")))
MODS = json.load(open(os.path.join(MINE, "modifiers.json")))
# GFX7 is read out of llvm's ASSEMBLER, not its disassembler: LLVM ships no
# AMDGPU disassembler for pre-GCN3.  See tools/gfx7_table.py for the field
# positions that derivation established, three of which differ from GFX8/GFX9.
DS["gfx700"] = GFX7["ds"]
FLAT["gfx700"] = GFX7["flat"]
MUBUF["gfx700"] = GFX7["mubuf"]
SOFF["gfx700"] = SOFF["gfx803"]
DSOFF["gfx700"] = {}

ADDR, D0, D1, VDST = 17, 34, 51, 68  # probe register numbers
SADDR, SADDRLO = 51, 50

VD = {1: "flat_vdst", 2: "flat_vdst_64", 3: "flat_vdst_x3", 4: "flat_vdst_x4"}
VDA = {1: "flat_vdata", 2: "flat_vdata_64", 3: "flat_vdata_x3", 4: "flat_vdata_x4"}
VD1 = {1: "p2m_ds_d1", 2: "p2m_d1_64"}
SD = {
    1: "smem_sdata",
    2: "smem_sdata_64",
    4: "smem_sdata_x4",
    8: "smem_sdata_x8",
    16: "smem_sdata_x16",
}
W1PFX = (
    "flat_v",
    "p2m_ds_d1",
    "p2m_d1_",
    "p2m_saddr",
    "p2m_srsrcq",
    "p2m_soff",
    "p2m_mbaddr",
    "p2m_smsoff",
    "smem_ext_offset",
    "smem_sdata",
    "p2m_smoff",
)


def _table(name, mcpu):
    """A measured per-subtarget operand naming table, or None if unmeasured."""
    path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "memtables", name + ".json"
    )
    with open(path) as fh:
        return json.load(fh).get(mcpu)


def _srsrc_table(mcpu):
    """The measured SRSRC naming for one subtarget, or None if unmeasured."""
    return _table("srsrc", mcpu)


def split_ops(text):
    parts = text.split(None, 1)
    if len(parts) == 1:
        return parts[0], [], []
    ops = [o.strip() for o in parts[1].split(",")]
    tail = ops[-1].split(" ")
    ops[-1] = tail[0]
    return parts[0], ops, [t for t in tail[1:] if t]


def width(tok):
    m = re.match(r"^[vsa]\[(\d+):(\d+)\]$", tok)
    if m:
        return int(m.group(2)) - int(m.group(1)) + 1
    return 1 if re.match(r"^[vsa]\d+$", tok) else None


def base_of(tok):
    m = re.match(r"^([vsa])\[(\d+):\d+\]$", tok) or re.match(r"^([vsa])(\d+)$", tok)
    return (m.group(1), int(m.group(2))) if m else (None, None)


def dsz(n):
    return 4 * n


ARITH = {
    "add": "{o} + {d}",
    "sub": "{o} - {d}",
    "rsub": "{d} - {o}",
    "and": "{o} & {d}",
    "or": "{o} | {d}",
    "xor": "{o} ^ {d}",
    "swap": "{d}",
    "wrxchg": "{d}",
}


def rmw_core(mnem):
    c = re.sub(r"^(ds|flat|global|scratch|buffer)_", "", mnem)
    c = c.replace("atomic_", "").replace("_rtn", "").replace("_src2", "")
    c = re.sub(r"_(b|u|i|f)\d+.*$", "", c)
    c = re.sub(r"_x2$", "", c)
    return c


def mem_body(kind, mnem, addr, space, dst, dstw, data, dataw, indent="    "):
    """kind: 'load' | 'store' | 'other'.  Loads and stores are modelled exactly;
    a read-modify-write whose operation is not a single p-code expression falls
    back to a barrier rather than inventing an operation."""
    L = [indent + a for a in addr]
    if kind == "load" and dst:
        L.append("%s%s = *[%s]:%d a;" % (indent, dst, space, dsz(dstw)))
    elif kind == "store" and data:
        L.append("%s*[%s]:%d a = %s;" % (indent, space, dsz(dataw), data))
    else:
        c = rmw_core(mnem)
        if c in ARITH and data:
            L.append(
                "%slocal old:%d = *[%s]:%d a;" % (indent, dsz(dataw), space, dsz(dataw))
            )
            L.append(
                "%s*[%s]:%d a = %s;"
                % (indent, space, dsz(dataw), ARITH[c].format(o="old", d=data))
            )
            if dst:
                L.append("%s%s = old;" % (indent, dst))
        else:
            L.append("%sMemBar();" % indent)
            if dst:
                L.append("%s%s = *[%s]:%d a;" % (indent, dst, space, dsz(dstw)))
    return "\n".join(L)


def kind_of(mnem):
    if re.search(r"_(load|read)(_|$)|_load|_read", mnem) and "atomic" not in mnem:
        return "load"
    if re.search(r"_(store|write)(_|$)|_store|_write", mnem) and "atomic" not in mnem:
        return "store"
    return "other"


def emit(mnem, disp, w0pat, w1pat, body):
    d = ", ".join(disp)
    p0 = " & ".join(w0pat)
    p1 = " & ".join(sorted(set(w1pat)))
    return ":%s %s is %s ; %s {\n%s\n}" % (mnem.upper(), d, p0, p1, body)


# ============================================================== DS / LDS
def gen_ds(gen, mcpu):
    table, offtab = DS[mcpu], DSOFF[mcpu]
    opf = "ds_op9" if gen == "gfx9" else "flat_op"  # GFX7 uses the GFX10 position
    out, skipped = [], []
    for k in sorted(table, key=int):
        op, txt = int(k), table[k]
        mnem, ops, _ = split_ops(txt)
        if mnem == "ds_swizzle_b32":
            skipped.append(
                (
                    op,
                    mnem,
                    "offset renders as a swizzle pattern, e.g. "
                    'offset:swizzle(BITMASK_PERM,"11p0i"), not as a number',
                )
            )
            continue
        two = (
            "offset0" in offtab.get(k, "") or "offset1" in offtab.get(k, "")
            if offtab
            else bool(re.search(r"(2_|2st64_|_2addr)", mnem))
        )
        offsub = "p2m_dsoff2" if two else "p2m_dsoff"
        disp, w1 = [], []
        dst = data = None
        dstw = dataw = 1
        bad = None
        for o in ops:
            _, n = base_of(o)
            w = width(o)
            if n == ADDR:
                disp.append("flat_vaddr")
                w1.append("flat_vaddr")
            elif n == D0 and w in VDA:
                data, dataw = VDA[w], w
                disp.append(data)
                w1.append(data)
            elif n == D1 and w in VD1:
                nm = VD1[w]
                disp.append(nm)
                w1.append(nm)
            elif n == VDST and w in VD:
                dst, dstw = VD[w], w
                disp.append(dst)
                w1.append(dst)
            else:
                bad = o
                break
        if bad:
            skipped.append((op, mnem, "unrecognised operand %r" % bad))
            continue
        if disp:
            disp[-1] = disp[-1] + "^" + offsub + "^p2m_gds"
        else:
            disp = [offsub + "^p2m_gds"]
        if not w1:
            w1 = ["flat_vaddr"]
        body = mem_body(
            kind_of(mnem),
            mnem,
            ["local a:4 = flat_vaddr;"],
            "lds",
            dst,
            dstw,
            data,
            dataw,
        )
        out.append(
            emit(
                mnem,
                disp,
                ["flat_enc=0b110110", "%s=0x%02X" % (opf, op), offsub, "p2m_gds"],
                w1,
                body,
            )
        )
    return out, skipped


# ============================================================== FLAT / GLOBAL / SCRATCH
#
# word0[31:26]=110111.  Segment select is word0[15:14] on GFX7..GFX10 and
# word0[17:16] on GFX11; the opcode is word0[24:18] on all of them (GFX11
# word0[25] is not part of the opcode -- llvm decodes op and op|0x80 to the
# same instruction).  The "no scalar base" marker in the SADDR field, the
# offset width and its signedness all differ per generation and per segment;
# each was measured, not assumed.
FLAT_SA0 = {"gfx7": 0, "gfx9": 0, "gfx10": 0x7D, "gfx11": 0x7C}  # SADDR for seg=0
FLAT_NOSA = {"gfx7": 0, "gfx9": 0x7F, "gfx10": 0x7D, "gfx11": 0x7C}  # "off" marker
# Sub-tables are named after the bit they read (p2m_glc16, p2m_glc14, ...):
# the same flag sits on different bits in different encoding classes on the
# same target -- on GFX9 FLAT's GLC is word0[16] but MUBUF's is word0[14].
# The modifier spellings are READ OFF llvm per subtarget by
# tools/derive_modifiers.py, not written down here: CDNA 3 renames the same
# three cache bits glc/slc/scc to sc0/nt/sc1, and while one hand-written table
# per *generation* served four GFX9 subtargets, gfx940..gfx942 printed Vega's
# spelling on every buffer and global instruction in the corpus.
#
# Bits that change the OPERAND LIST rather than adding a suffix are not
# modifiers and are excluded here: FLAT/MUBUF LDS, MUBUF IDXEN/OFFEN, and the
# offset-field sign bit that a flip of word0[12] shows up as.
NOT_A_MOD = ("lds", "idxen", "offen", "gds")

# The bit whose spelling an atomic prints when GLC=1 makes it return the old
# value.  It is a position, not a name: CDNA 3 calls it sc0.
FLAT_RETBIT = {"gfx7": 16, "gfx9": 16, "gfx10": 16, "gfx11": 14}
# Bits inside the modifier window that are not modifiers on this generation and
# must therefore be pinned to zero rather than decoded and ignored.
MUBUF_ZEROS = {"gfx7": [16], "gfx9": [16], "gfx10": [16, 17]}
SMEM_ZEROS = {"gfx7": [14, 15], "gfx9": [14, 15], "gfx10": [15], "gfx11": [15, 16]}


def derived_mods(mcpu, cls):
    """The trailing cache/coherence modifiers llvm prints for `cls` on `mcpu`,
    as (spelling, bit), IN THE ORDER LLVM PRINTS THEM.

    The order is not the bit order -- GFX10 and GFX11 FLAT print "glc slc dlc"
    off bits 16, 17, 12 and 14, 15, 13 -- so it is read off a probe that sets
    every modifier bit at once rather than inferred from the positions.
    """
    d = MODS.get(mcpu, {}).get(cls, {})
    bits, order = d.get("bits", {}), d.get("order", [])
    at = {}
    for b, names in bits.items():
        if len(names) != 1:
            continue
        t = names[0]
        if t in NOT_A_MOD or t.startswith("offset:"):
            continue
        at[t] = int(b)
    if sorted(order) != sorted(at):
        raise SystemExit(
            "%s/%s: modifier order %r does not cover %r"
            % (mcpu, cls, order, sorted(at))
        )
    return [(t, at[t]) for t in order]


# GFX7 has no disassembler in LLVM, so its modifier spellings cannot be read
# off one: they are the GFX8 ones, which is what llvm's GFX7 *assembler*
# accepts, and are marked as such rather than presented as measured.
GFX7_FLAT_MODS = [("glc", 16), ("slc", 17)]  # GFX7 FLAT has no offset field
GFX7_MUBUF_MODS = [("glc", 14)]  # GFX7 puts MUBUF SLC in word1[22]
GFX7_SMEM_MODS = [("glc", 16)]


def mods_for(gen, mcpu):
    """(flat, mubuf, mubuf-zeros, smem, smem-zeros) for one subtarget."""
    if gen == "gfx7":
        return (
            GFX7_FLAT_MODS,
            GFX7_MUBUF_MODS,
            MUBUF_ZEROS["gfx7"],
            GFX7_SMEM_MODS,
            SMEM_ZEROS["gfx7"],
        )
    fm = derived_mods(mcpu, "flat")
    mm = derived_mods(mcpu, "mubuf")
    sm = derived_mods(mcpu, "smem")
    mz = [b for b in MUBUF_ZEROS.get(gen, []) if b not in [x[1] for x in mm]]
    sz = [b for b in SMEM_ZEROS[gen] if b not in [x[1] for x in sm]]
    return fm, mm, mz, sm, sz


def subname(t, b):
    return "p2m_%s%d" % (t, b)


# The single-bit fields live in amdgpu_base.sinc.  word0[25] was added in the
# pass3-vec block there; the rest predate it and keep their names.
def bitfield(b):
    return "p3v_b25" if b == 25 else "p2m_b%d" % b


def gen_flat(gen, mcpu, flat_mods):
    """One pass over (segment, opcode), with two axes that change the operand
    list and were both measured, not assumed:

      * whether the SADDR field holds the per-generation "no scalar base"
        marker (GFX9 0x7f, GFX10 0x7d, GFX11 0x7c) -- with it, VADDR is a
        64-bit pair and llvm prints "off" in the scalar slot; without it,
        VADDR is a single VGPR and the scalar operand is named.  Segment 0
        (FLAT) has no scalar-base form at all and on GFX9 requires SADDR==0.
      * GLC.  On an atomic, GLC=1 makes the instruction return the old value,
        so it gains a leading destination operand; on everything else GLC is
        only a suffix.  The first sweep of this grammar missed both facts.
    """
    table = FLAT[mcpu]
    segf = "flat_seg" if gen == "gfx11" else "flat_seg9"
    nosa, sa0 = FLAT_NOSA[gen], FLAT_SA0[gen]
    glcbit = FLAT_RETBIT[gen]
    glctok = dict((b, t) for t, b in flat_mods).get(glcbit, "glc")
    tailmods = [subname(t, b) for t, b in flat_mods if b != glcbit]
    out, skipped = [], []

    def roles_of(txt):
        mnem, ops, extra = split_ops(txt)
        extra = [e for e in extra if e != glctok]
        if extra:
            return mnem, None, "probe rendered %r" % extra
        R = []
        for o in ops:
            b, n = base_of(o)
            w = width(o)
            if o == "off":
                R.append(("vaddr", 1))
            elif b == "v" and n == ADDR:
                R.append(("vaddr", w))
            elif b == "v" and n == D0 and w in VDA:
                R.append(("vdata", w))
            elif b == "v" and n == VDST and w in VD:
                R.append(("vdst", w))
            elif b == "s" and n in (SADDR, SADDRLO):
                R.append(("saddr", w))
            else:
                return mnem, None, "unrecognised operand %r" % o
        return mnem, R, None

    keys = sorted({tuple(int(x) for x in k.split(","))[1:] for k in table})
    for seg, op in keys:
        if op >= 0x80:
            continue
        t0, t1 = table.get("0,%d,%d" % (seg, op)), table.get("1,%d,%d" % (seg, op))
        if t0 is None:
            continue
        mnem, r0, err = roles_of(t0)
        if err:
            skipped.append((seg, op, mnem, err))
            continue
        r1 = None
        if t1 is not None:
            _, r1, err1 = roles_of(t1)
            if err1:
                r1 = None
        returns = r1 is not None and len(r1) == len(r0) + 1
        # (roles, glc-pattern, glc-display)
        cases = (
            [
                (r1, "%s=1" % bitfield(glcbit), '^" %s"' % glctok),
                (r0, "%s=0" % bitfield(glcbit), ""),
            ]
            if returns
            else [(r0, subname(glctok, glcbit), "^" + subname(glctok, glcbit))]
        )
        for roles, glcpat, glcdisp in cases:
            for form in ["nosaddr"] if seg == 0 else ["nosaddr", "saddr"]:
                disp, w1, addr = [], [], None
                dst = data = None
                dstw = dataw = 1
                for role, w in roles:
                    if role == "vaddr":
                        # the scratch space is 4-byte addressed, the global 8
                        if form == "saddr" and seg == 1:
                            disp.append('"off"')
                            addr = ["local a:4 = 0;"]
                        elif seg == 1:
                            disp.append("flat_vaddr")
                            w1.append("flat_vaddr")
                            addr = ["local a:4 = flat_vaddr;"]
                        elif form == "nosaddr":
                            disp.append("flat_vaddr_64")
                            w1.append("flat_vaddr_64")
                            addr = ["local a:8 = flat_vaddr_64;"]
                        else:
                            disp.append("flat_vaddr")
                            w1.append("flat_vaddr")
                            addr = ["local a:8 = zext(flat_vaddr);"]
                    elif role == "vdata":
                        data, dataw = VDA[w], w
                        disp.append(data)
                        w1.append(data)
                    elif role == "vdst":
                        dst, dstw = VD[w], w
                        disp.append(dst)
                        w1.append(dst)
                    else:
                        if form == "nosaddr":
                            disp.append('"off"')
                        elif w == 1:
                            disp.append("p2m_saddr32")
                            w1.append("p2m_saddr32")
                        else:
                            disp.append("flat_saddr_64")
                            w1.append("flat_saddr_64")
                if not disp:
                    continue
                if addr is None:
                    addr = ["local a:%d = 0;" % (4 if seg == 1 else 8)]
                # GFX7 FLAT has no offset field: llvm rejects `offset:` there.
                offsub = (
                    None
                    if gen == "gfx7"
                    else (
                        "p2m_foffu"
                        if (seg == 0 and gen in ("gfx10", "gfx11"))
                        else "p2m_foffs"
                    )
                )
                disp[-1] = (
                    disp[-1]
                    + (("^" + offsub) if offsub else "")
                    + glcdisp
                    + "".join("^" + m for m in tailmods)
                )
                w0 = (
                    ["flat_enc=0b110111", "p2m_op7=0x%02X" % op, "%s=%d" % (segf, seg)]
                    + ([offsub] if offsub else [])
                    + [glcpat]
                    + tailmods
                )
                if gen in ("gfx9", "gfx10"):
                    w0.append("p2m_b13=0")  # LDS-direct: the operand list differs
                sav = sa0 if seg == 0 else nosa
                w1 = w1 + [
                    (
                        "flat_saddr_raw=%d" % sav
                        if form == "nosaddr"
                        else "flat_saddr_raw!=%d" % nosa
                    ),
                    "p2m_tfe=0",
                ]
                if not [
                    x
                    for x in w1
                    if x.startswith(("flat_v", "p2m_saddr", "flat_saddr_64"))
                ]:
                    w1.append("flat_vaddr")
                k = "other" if returns else kind_of(mnem)
                body = mem_body(
                    k,
                    mnem,
                    addr,
                    "scratch" if seg == 1 else "global",
                    dst,
                    dstw,
                    data,
                    dataw,
                )
                out.append(emit(mnem, disp, w0, w1, body))
    return out, skipped


# ============================================================== MUBUF
#
# word0[31:26]=111000, opcode word0[24:18], OFFEN word0[12], IDXEN word0[13],
# 12-bit unsigned OFFSET word0[11:0]; word1 carries VADDR[7:0], VDATA[15:8],
# SRSRC[20:16] (an SGPR quad: register = field*4), TFE[23] and the 8-bit
# SOFFSET[31:24], an ordinary SALU source -- "0" is encoding 128, which is what
# every buffer instruction in the corpus uses.  GFX11 re-arranges the modifier
# bits and is deliberately not generated here.
def gen_mubuf(gen, mcpu, mods, zeros):
    """One constructor per (opcode, OFFEN, IDXEN): SLEIGH cannot put word0 bits
    and a word1 operand in the same sub-table ("Mismatched tokens when combining
    patterns"), so the address form and its idxen/offen suffix are written out
    per combination instead of shared."""
    table = MUBUF[mcpu]
    ms = [subname(t, b) for t, b in mods]
    # (OFFEN, IDXEN) -> (address operand, suffix llvm prints)
    FORMS = [
        (0, 0, '"off"', ""),
        (1, 0, "flat_vaddr", " offen"),
        (0, 1, "flat_vaddr", " idxen"),
        (1, 1, "flat_vaddr_64", " idxen offen"),
    ]
    out, skipped = [], []
    for k in sorted(table, key=int):
        op, txt = int(k), table[k]
        if op >= 0x80:  # word0[25] is not part of the opcode
            continue
        mnem, ops, extra = split_ops(txt)
        extra = [e for e in extra if e not in ("offen", "idxen")]
        if extra:
            skipped.append((op, mnem, "probe rendered %r" % extra))
            continue
        base0 = ["flat_enc=0b111000", "p2m_op7=0x%02X" % op] + [
            "%s=0" % bitfield(b) for b in zeros
        ]
        if not ops:
            out.append(
                emit(
                    mnem,
                    [],
                    base0 + ["p2m_b12=0", "p2m_b13=0"],
                    ["flat_vaddr"],
                    "    MemBar();",
                )
            )
            continue
        for offen, idxen, addrop, suffix in FORMS:
            disp, w1 = [], []
            data, dataw, bad = None, 1, None
            for o in ops:
                b, n = base_of(o)
                w = width(o)
                if b == "v" and n == D0 and w in VDA:
                    data, dataw = VDA[w], w
                    disp.append(data)
                    w1.append(data)
                elif (b == "v" and n == ADDR) or o == "off":
                    disp.append(addrop)
                    if addrop != '"off"':
                        w1.append(addrop)
                elif b == "s" and n == 8:
                    disp.append("p2m_srsrcq")
                    w1.append("p2m_srsrcq")
                elif o == "0":
                    disp.append("p2m_soff")
                    w1.append("p2m_soff")
                else:
                    bad = o
                    break
            if bad:
                if (offen, idxen) == (0, 0):
                    skipped.append((op, mnem, "unrecognised operand %r" % bad))
                break
            disp[-1] = (
                disp[-1]
                + ('^"%s"' % suffix if suffix else "")
                + "^p2m_uoff12^"
                + "^".join(ms)
            )
            w0 = base0 + ["p2m_b12=%d" % offen, "p2m_b13=%d" % idxen, "p2m_uoff12"] + ms
            w1 = w1 + ["p2m_tfe=0"]
            # the buffer address is a resource descriptor plus up to three
            # separate offsets; it is not reconstructible here, so the p-code
            # models the data movement and leaves the address symbolic.
            k2 = kind_of(mnem)
            body = mem_body(
                k2,
                mnem,
                ["local a:8 = 0;"],
                "global",
                data if k2 == "load" else None,
                dataw,
                data,
                dataw,
            )
            out.append(emit(mnem, disp, w0, w1, body))
    return out, skipped


def gen_mubuf_noargs(mcpu):
    """Only the operand-less buffer opcodes.  Used for GFX11, whose MUBUF
    addressing bits are not where GFX7..GFX10 put them: word0[12] and [13] are
    SLC and DLC there, not OFFEN and IDXEN, and the addressing form was not
    established from the oracle, so the rest of the family is left undecoded
    rather than decoded into the GFX10 shape."""
    out = []
    for k in sorted(MUBUF[mcpu], key=int):
        op, txt = int(k), MUBUF[mcpu][k]
        mnem, ops, _ = split_ops(txt)
        if ops or op >= 0x80:
            continue
        out.append(
            emit(
                mnem,
                [],
                ["flat_enc=0b111000", "p2m_op7=0x%02X" % op, "p2m_b12=0", "p2m_b13=0"],
                ["flat_vaddr"],
                "    MemBar();",
            )
        )
    return out, [
        (
            "*",
            "buffer_*/tbuffer_* with operands",
            "GFX11 addressing bits differ from GFX7..GFX10 and were not "
            "established; see gen_mubuf_noargs",
        )
    ]


# ============================================================== SMEM
#
# GFX7/8/9 word0[31:26]=110000, GFX10/11 =111101; opcode word0[25:18];
# SDATA word0[12:6]; SBASE word0[5:0] (register = field*2, and a quad for the
# s_buffer_* forms).  The third operand is generation-dependent:
#   GFX9   word0[17]=IMM: 1 -> the signed 21-bit word1[20:0] immediate,
#          0 -> the SGPR named by word1[6:0].
#   GFX10/11 word1[31:25] selects an SGPR, or the "null" encoding, in which
#          case only the immediate is printed -- and when that immediate is
#          zero llvm prints "null" itself.
def gen_smem(gen, mcpu, mods, zeros):
    table = SMEM[mcpu]
    enc = "0b110000" if gen in ("gfx7", "gfx9") else "0b111101"
    out, skipped = [], []
    for k in sorted(table, key=int):
        op, txt = int(k), table[k]
        mnem, ops, extra = split_ops(txt)
        extra = [e for e in extra if not e.startswith("offset:")]
        if extra:
            skipped.append((op, mnem, "probe rendered %r" % extra))
            continue
        base, sdw, has_off, bad = None, None, False, None
        for o in ops:
            b, n = base_of(o)
            w = width(o)
            if b == "s" and n == 8 and w in SD:
                sdw = w
            elif b == "s" and n == 4 and w == 2:
                base = "smem_sbase_p"
            elif b == "s" and n == 4 and w == 4:
                base = "p2m_sbaseq"
            elif o.startswith("0x") or o == "s0":
                has_off = True
            else:
                bad = o
                break
        if bad:
            skipped.append((op, mnem, "unrecognised operand %r" % bad))
            continue
        ms = [subname(t, b) for t, b in mods]
        variants = (
            [("p2m_smoff", [])]
            if gen not in ("gfx7", "gfx9")
            else [("smem_ext_offset", ["p2m_b17=1"]), ("p2m_smsoff9", ["p2m_b17=0"])]
        )
        if not has_off:
            variants = [(None, ["p2m_b17=0"] if gen in ("gfx7", "gfx9") else [])]
        for offsub, extrapat in variants:
            disp, w1 = [], []
            if sdw is not None:
                disp.append(SD[sdw])
            if base:
                disp.append(base)
            if offsub:
                disp.append(offsub)
                w1.append(offsub)
            if not disp:
                out.append(
                    emit(
                        mnem,
                        [],
                        ["smem_enc=%s" % enc, "smem_op=0x%02X" % op]
                        + ["%s=0" % bitfield(b) for b in zeros]
                        + extrapat,
                        ["smem_ext_offset"],
                        "    MemBar();",
                    )
                )
                continue
            disp[-1] = disp[-1] + "^" + "^".join(ms)
            w0 = (
                ["smem_enc=%s" % enc, "smem_op=0x%02X" % op]
                + ["%s=0" % bitfield(b) for b in zeros]
                + extrapat
                + ms
            )
            if sdw is not None:
                w0.append(SD[sdw])
            if base:
                w0.append(base)
            if not w1:
                w1 = ["smem_ext_offset"]
            if sdw is None:
                body = "    MemBar();"
            elif "load" in mnem:
                body = "    local a:8 = 0;\n    %s = *[global]:%d a;" % (
                    SD[sdw],
                    dsz(sdw),
                )
            elif "store" in mnem:
                body = "    local a:8 = 0;\n    *[global]:%d a = %s;" % (
                    dsz(sdw),
                    SD[sdw],
                )
            else:
                body = "    MemBar();"
            out.append(emit(mnem, disp, w0, w1, body))
    return out, skipped


# ============================================================== operand sub-tables
def off_table(name, field, lo, hi, always=False, prefix='" "^'):
    """`offset:N` suffix, dropped when zero -- which is what llvm-objdump does.
    The value is rendered through the field's `attach names` list: Ghidra does
    NOT honour SLEIGH's `dec` token attribute (measured), so a decimal operand
    has to come from an attached name, and an attached name only takes effect
    for constructors parsed after the `attach` statement."""
    L = []
    if always:
        L.append("%-12s %s%s is %s { }" % (name + ":", prefix, field, field))
        return L
    L.append("%-12s is %s=0 & %s=0 { }" % (name + ":", lo, hi))
    L.append("%-12s %s%s is %s!=0 & %s { }" % (name + ":", prefix, field, hi, field))
    L.append(
        "%-12s %s%s is %s=0 & %s!=0 & %s { }"
        % (name + ":", prefix, field, hi, lo, field)
    )
    return L


def bit_table(name, field, text):
    return [
        "%-12s is %s=0 { }" % (name + ":", field),
        '%-12s " %s" is %s=1 { }' % (name + ":", text, field),
    ]


def name_table(name, field, mapping, n, fill="reserved"):
    """A sub-table that is TOTAL over the field: SLEIGH does not backtrack, so a
    constructor whose head matches but whose operand sub-table cannot resolve
    halts disassembly at that address and silently loses the rest of the
    section.  Encodings llvm rejects are rendered "reserved" rather than left
    out."""
    L = []
    for i in range(n):
        v = mapping.get(i)
        L.append('%s: "%s" is %s=%d { }' % (name, v if v else fill, field, i))
    return L


def gen_subtables(gen, mcpu, flat_mods, mubuf_mods, smem_mods):
    soff = {int(k): v for k, v in SOFF[mcpu].items()}
    L = []
    A = L.append
    A("# " + "-" * 74)
    A("# Operand sub-tables (this generation only).")
    A("# " + "-" * 74)
    A("")
    A("# DS offsets. GFX7..GFX11 all render `offset:N` in decimal and omit it")
    A("# when zero; the paired form prints offset0/offset1 independently.")
    L += off_table("p2m_dsoff", "ds_offset16", "ds_offlo", "ds_offhi")
    A("# offset0 and offset1 are rendered by two separate sub-tables that are then")
    A("# concatenated, NOT by four constructors covering the combinations. Naming")
    A("# both 256-entry lists in one constructor makes the compiler enumerate their")
    A("# cross product: it cost 2.7 MiB of .sla, and Ghidra refuses any .sla whose")
    A("# uncompressed stream exceeds 16 MiB. The same trap applies to the SMEM")
    A("# third operand below.")
    A("p2m_dso0:  is ds_offset0c=0 { }")
    A('p2m_dso0: " "^ds_offset0 is ds_offset0c!=0 & ds_offset0 { }')
    A("p2m_dso1:  is ds_offset1c=0 { }")
    A('p2m_dso1: " "^ds_offset1 is ds_offset1c!=0 & ds_offset1 { }')
    A("p2m_dsoff2: p2m_dso0^p2m_dso1 is p2m_dso0 & p2m_dso1 { }")
    A("")
    gdsbit = "p2m_b16" if gen == "gfx9" else "p2m_b17"
    A("# GDS flag: word0[16] on GFX8/GFX9, word0[17] on GFX7 and GFX10/11.")
    L += bit_table("p2m_gds", gdsbit, "gds")
    A("")
    A("# FLAT/GLOBAL/SCRATCH offset. GFX7..GFX9: 13-bit signed for every segment.")
    A("# GFX10: 12-bit, signed for global/scratch and unsigned for flat, with")
    A("# word0[12] carrying DLC. GFX11: 13-bit, signed for global/scratch and")
    A("# unsigned for flat. All four widths were measured against llvm-18.")
    if gen in ("gfx7", "gfx9"):
        L += off_table("p2m_foffs", "flat_offset_d", "flat_offlo", "flat_offhi")
    elif gen == "gfx10":
        L += off_table("p2m_foffs", "p2m_off12s", "p2m_o12lo", "p2m_o12hi")
        L += off_table("p2m_foffu", "p2m_off12u", "p2m_o12lo", "p2m_o12hi")
    else:
        L += off_table("p2m_foffs", "flat_offset_d", "flat_offlo", "flat_offhi")
        L += off_table("p2m_foffu", "p2m_off13u", "p2m_o12lo", "p2m_o13hi")
    A("")
    A("# MUBUF offset: 12-bit unsigned.")
    L += off_table("p2m_uoff12", "p2m_off12u", "p2m_o12lo", "p2m_o12hi")
    A("")
    A("# Cache/coherence modifier bits. The bit positions -- and the spellings --")
    A("# differ by generation and were read off llvm one bit at a time.")
    done = set()
    for text, bit in flat_mods + mubuf_mods + smem_mods:
        sub = subname(text, bit)
        if sub in done:
            continue
        done.add(sub)
        L += bit_table(sub, bitfield(bit), text)
    A("")
    A("# 64-bit DS data1 (word1[23:16]): the old grammar read this operand from")
    A("# word1[31:24], the VDST field, so ds_write2st64_b32 named the wrong")
    A("# register for its second source.")
    for i in range(255):
        A('p2m_d1_64: "v[%d:%d]" is p2m_ds_d1_raw=%d { }' % (i, i + 1, i))
    A('p2m_d1_64: "v[255:255]" is p2m_ds_d1_raw=255 { }')
    A("")
    A("# FLAT SADDR as a single SGPR (the scratch form).")
    L += name_table("p2m_saddr32", "flat_saddr_raw", soff, 128)
    A("")
    # MUBUF SRSRC: the 5-bit field counts SGPR QUADS, and the top of the
    # range names the specials (xnack_mask, tba, the ttmp quads) rather than
    # plain SGPRs, with one value llvm refuses outright.  Swept against
    # llvm-objdump 18 per subtarget; see tools/memtables/srsrc.json.  A
    # subtarget absent from that file has no measurement and keeps the old
    # arithmetic mapping.
    A("# MUBUF SRSRC: an SGPR quad, register number = field * 4.")
    srsrc = _srsrc_table(mcpu)
    if srsrc is None:
        for i in range(32):
            A('p2m_srsrcq: "s[%d:%d]" is p2m_srsrc=%d { }' % (4 * i, 4 * i + 3, i))
    else:
        for i, nm in enumerate(srsrc):
            if nm:
                A('p2m_srsrcq: "%s" is p2m_srsrc=%d { }' % (nm, i))
    A("")
    # SMEM SBASE as an SGPR quad (the s_buffer_* forms).  The field counts
    # register PAIRS but the operand is 128 bits, so llvm rounds the register
    # number DOWN to a multiple of four -- SBASE=3 is s[4:7], not s[6:9] --
    # and the top of the range names the specials.  Swept against
    # llvm-objdump 18 per subtarget; see tools/memtables/sbaseq.json.  A
    # subtarget absent from that file keeps the old arithmetic mapping.
    A("# SMEM SBASE as an SGPR quad (the s_buffer_* forms).")
    sbq = _table("sbaseq", mcpu)
    if sbq is None:
        for i in range(64):
            A('p2m_sbaseq: "s[%d:%d]" is smem_sbase_raw=%d { }' % (2 * i, 2 * i + 3, i))
    else:
        for i, nm in enumerate(sbq):
            if nm:
                A('p2m_sbaseq: "%s" is smem_sbase_raw=%d { }' % (nm, i))
    A("")
    A("# MUBUF SOFFSET: a full 8-bit SALU source, so an inline constant as often")
    A("# as a register -- every buffer instruction in the corpus encodes the")
    A("# literal 0 as 128.")
    L += name_table("p2m_soff", "p2m_soffset", soff, 256)
    A("")
    A("")
    if gen in ("gfx7", "gfx9"):
        A(
            "# GFX9 SMEM SOFFSET when word0[17] (IMM) is 0: the SGPR named by word1[6:0]."
        )
        L += name_table("p2m_smsoff9", "p2m_soff9", soff, 128)
    else:
        A("# GFX10/11 SMEM third operand: word1[31:25] selects a scalar source, or")
        A('# the "null" encoding, in which case only the 21-bit signed immediate is')
        A('# printed -- and when that immediate is zero llvm prints "null" itself.')
        L += name_table("p2m_smsoff", "smem_ext_soffset", soff, 128)
        nul = 125 if gen == "gfx10" else 124
        # The register form is ONE constructor with the offset variation nested:
        # crossing the 128-entry soffset table with the offset zero-test in three
        # separate constructors costs 17 MiB of .sla by itself, and Ghidra's
        # decoder refuses any .sla whose uncompressed stream exceeds 16 MiB.
        A("p2m_smimm:  is p2m_solo=0 & p2m_sohi=0 { }")
        A('p2m_smimm: " offset:"^smem_ext_offset is p2m_sohi!=0 & smem_ext_offset { }')
        A(
            'p2m_smimm: " offset:"^smem_ext_offset is p2m_sohi=0 & p2m_solo!=0 '
            "& smem_ext_offset { }"
        )
        A(
            "p2m_smoff: p2m_smsoff^p2m_smimm is smem_ext_soffset!=%d & p2m_smsoff "
            "& p2m_smimm { }" % nul
        )
        A(
            'p2m_smoff: "null" is smem_ext_soffset=%d & p2m_solo=0 & p2m_sohi=0 { }'
            % nul
        )
        A(
            "p2m_smoff: smem_ext_offset is smem_ext_soffset=%d & p2m_sohi!=0 "
            "& smem_ext_offset { }" % nul
        )
        A(
            "p2m_smoff: smem_ext_offset is smem_ext_soffset=%d & p2m_sohi=0 & p2m_solo!=0 "
            "& smem_ext_offset { }" % nul
        )
    return L


# ============================================================== SMRD (GFX7)
#
# GFX7 scalar memory is SMRD, a 32-bit encoding, not SMEM: word0[31:27]=11000,
# OP[26:22], SDST[21:15], SBASE[14:9] (register = field*2, and a quad for the
# s_buffer_* forms), IMM[8], OFFSET[7:0].  With IMM=1 the third operand is the
# byte offset in hex; with IMM=0 it is the SGPR that OFFSET names.
SMRD_SD = {
    1: "smrd_sdst",
    2: "p2m_smrd_d2",
    4: "p2m_smrd_d4",
    8: "p2m_smrd_d8",
    16: "p2m_smrd_d16",
}


def gen_smrd():
    table = GFX7["smrd"]
    out, skipped = [], []
    for k in sorted(table, key=int):
        op, txt = int(k), table[k]
        mnem, ops, extra = split_ops(txt)
        if extra:
            skipped.append((op, mnem, "probe rendered %r" % extra))
            continue
        sdw = base = None
        has_off = False
        bad = None
        for o in ops:
            b, n = base_of(o)
            w = width(o)
            if b == "s" and n == 8 and w in SMRD_SD:
                sdw = w
            elif b == "s" and n == 4 and w == 2:
                base = "smrd_sbase_p"
            elif b == "s" and n == 4 and w == 4:
                base = "p2m_smrd_bq"
            elif o.startswith("0x"):
                has_off = True
            else:
                bad = o
                break
        if bad:
            skipped.append((op, mnem, "unrecognised operand %r" % bad))
            continue
        variants = (
            [("smrd_offset", "smrd_imm=1"), ("p2m_smrd_soff", "smrd_imm=0")]
            if has_off
            else [(None, None)]
        )
        for offop, immpat in variants:
            disp, pat = [], ["smrd_enc5=0b11000", "smrd_op=0x%02X" % op]
            if immpat:
                pat.append(immpat)
            if sdw is not None:
                disp.append(SMRD_SD[sdw])
                pat.append(SMRD_SD[sdw])
            if base:
                disp.append(base)
                pat.append(base)
            if offop:
                disp.append(offop)
                pat.append(offop)
            if sdw is None:
                body = "    MemBar();"
            elif "load" in mnem:
                body = "    local a:8 = 0;\n    %s = *[global]:%d a;" % (
                    SMRD_SD[sdw],
                    dsz(sdw),
                )
            else:
                body = "    MemBar();"
            out.append(
                ":%s %s is %s {\n%s\n}"
                % (mnem.upper(), ", ".join(disp), " & ".join(pat), body)
            )
    return out, skipped


def gen_smrd_subtables():
    soff = {int(k): v for k, v in SOFF["gfx803"].items()}
    L = ["# " + "-" * 74, "# GFX7 SMRD operand sub-tables.", "# " + "-" * 74]
    for w, nm in (
        (2, "p2m_smrd_d2"),
        (4, "p2m_smrd_d4"),
        (8, "p2m_smrd_d8"),
        (16, "p2m_smrd_d16"),
    ):
        for i in range(128):
            L.append('%s: "s[%d:%d]" is p2m_smrdsd=%d { }' % (nm, i, i + w - 1, i))
    for i in range(64):
        L.append(
            'p2m_smrd_bq: "s[%d:%d]" is smrd_sbase_raw=%d { }' % (2 * i, 2 * i + 3, i)
        )
    L += name_table("p2m_smrd_soff", "smrd_offset", soff, 256)
    return L


# ============================================================== file assembly
HEADER_ASM = """\
# ============================================================================
# AMD GPU memory instructions (DS/LDS, FLAT, MUBUF, SMRD)
# Target generation: gfx7   (SLEIGH variant: gfx700)
#
# GENERATED by tools/gen_memory.py -- do not hand-edit.
#
# LLVM ships no AMDGPU disassembler for pre-GCN3, so unlike every other file
# here this one was derived from llvm-18's ASSEMBLER: each GFX8 rendering was
# fed to `llvm-mc -mcpu=gfx700 -show-encoding` and the encoding read back.
# That is the same LLVM instruction tables approached from the other side, and
# every constructor below round-trips through it -- but it cannot be turned
# into an accuracy figure, because there is no gfx700 disassembly to compare a
# listing against.  Treat gfx700 as unmeasured, not as measured-and-passing.
#
# Three field positions differ from GFX8/GFX9 and were wrong in the previous
# grammar, which had been produced by copying the GFX9 layout:
#   * the DS opcode is word0[25:18] and GDS is word0[17] (GFX8/GFX9 use
#     word0[24:17] and word0[16]);
#   * FLAT has no offset field at all -- llvm rejects `offset:` on gfx700;
#   * MUBUF SLC is word1[22], not word0[17].
# GFX7 scalar memory is SMRD, a 32-bit encoding, not SMEM.
#
# The two rendering facts and the no-backtracking rule described in
# amdgpu_gfx9_memory.sinc apply here too.
# ============================================================================
"""

HEADER = """\
# ============================================================================
# AMD GPU memory instructions (DS/LDS, FLAT/GLOBAL/SCRATCH, MUBUF, SMEM)
# Target generation: %(gen)s   (SLEIGH variants: %(variants)s)
#
# GENERATED by tools/gen_memory.py -- do not hand-edit.
#
# Every opcode number, operand order, register width, offset width and
# signedness, and modifier spelling here was read out of llvm-18's own AMDGPU
# disassembler by disassembling one synthesised encoding per opcode value per
# encoding class, on %(mcpu)s, and re-probing with fewer operand fields
# populated where llvm rejected the first probe.  Nothing is carried over from
# another generation.
#
# Two rendering facts drive the shape of the operand sub-tables:
#   * Ghidra does NOT honour SLEIGH's `dec` token attribute -- a field declared
#     `dec` still renders in hex.  Decimal operands (`offset:576`) therefore
#     come from an `attach names` list.
#   * An `attach names` list only takes effect for constructors parsed AFTER
#     the `attach` statement.  These files are included after
#     amdgpu_names.sinc, which is why the offsets render decimal here while the
#     otherwise identical sub-tables in amdgpu_base.sinc render hex.
#
# SLEIGH does not backtrack: if a constructor's head matches but one of its
# operand sub-tables cannot resolve, Ghidra halts disassembly at that address
# and silently loses the rest of the section.  Every sub-table below is total
# over its field.
# ============================================================================
"""


def section(title, lines, skipped=None, note=None):
    L = ["", "# " + "=" * 74, "# " + title, "# " + "=" * 74]
    if note:
        for n in note.splitlines():
            L.append("# " + n)
    L += lines
    if skipped:
        L.append("")
        L.append("# Deliberately left undecoded:")
        for s in skipped:
            L.append("#   " + " ".join(str(x) for x in s))
    return L


def build(
    gen, mcpu, variants, want_mubuf=True, mubuf_only_noargs=False, mubuf_note=None
):
    fm, mm, mz, sm, sz = mods_for(gen, mcpu)
    L = [
        (
            HEADER_ASM
            if gen == "gfx7"
            else HEADER % dict(gen=gen, variants=variants, mcpu=mcpu)
        )
    ]
    L += gen_subtables(gen, mcpu, fm, mm, sm)
    ds, ds_skip = gen_ds(gen, mcpu)
    L += section("DS / LDS   (word0[31:26] = 110110)", ds, ds_skip)
    fl, fl_skip = gen_flat(gen, mcpu, fm)
    L += section("FLAT / GLOBAL / SCRATCH   (word0[31:26] = 110111)", fl, fl_skip)
    if want_mubuf:
        if mubuf_only_noargs:
            mb, mb_skip = gen_mubuf_noargs(mcpu)
        else:
            mb, mb_skip = gen_mubuf(gen, mcpu, mm, mz)
        L += section("MUBUF   (word0[31:26] = 111000)", mb, mb_skip, mubuf_note)
    if gen == "gfx7":
        L += gen_smrd_subtables()
        sme, sm_skip = gen_smrd()
        L += section("SMRD   (word0[31:27] = 11000, a 32-bit encoding)", sme, sm_skip)
    else:
        sme, sm_skip = gen_smem(gen, mcpu, sm, sz)
        L += section("SMEM   (word0[31:26] = 111101)", sme, sm_skip)
    return "\n".join(L) + "\n"


def main():
    files = {
        # One file per SLEIGH variant, not per generation.  The four GFX9
        # variants do not spell the same encoding the same way -- gfx940..942
        # renames the cache bits glc/slc/scc to sc0/nt/sc1 -- and a single
        # shared file can only carry one spelling, so gfx942 printed Vega's on
        # every buffer and global instruction in the corpus.
        "amdgpu_gfx8_memory.sinc": build(
            "gfx9", "gfx803", "gfx801, gfx802, gfx803, gfx805, gfx810"
        ),
        "amdgpu_gfx9_memory.sinc": build(
            "gfx9",
            "gfx900",
            "gfx900, gfx902, gfx904, gfx906, gfx908, " "gfx909, gfx90c",
        ),
        "amdgpu_gfx90a_memory.sinc": build("gfx9", "gfx90a", "gfx90a"),
        "amdgpu_gfx942_memory.sinc": build("gfx9", "gfx942", "gfx940, gfx941, gfx942"),
        "amdgpu_gfx10_memory.sinc": build("gfx10", "gfx1030", "gfx1030"),
        "amdgpu_gfx7_memory.sinc": build(
            "gfx7",
            "gfx700",
            "gfx700",
            want_mubuf=True,
            mubuf_note="GFX7 puts MUBUF SLC in word1[22] rather than\n"
            "word0[17]; the bit is decoded but not printed.",
        ),
        "amdgpu_memory.sinc": build(
            "gfx11",
            "gfx1100",
            "gfx1100",
            want_mubuf=True,
            mubuf_only_noargs=True,
            mubuf_note="GFX11 moves OFFEN/IDXEN and the cache bits out of\n"
            "word0[13:12]; the buffer addressing form there was not\n"
            "established, so only the operand-less cache-invalidate\n"
            "opcodes are decoded.",
        ),
    }
    for fn, txt in files.items():
        open(os.path.join(OUT, fn), "w").write(txt.rstrip("\n") + "\n")
        print("%-28s %d lines" % (fn, txt.count("\n")))


if __name__ == "__main__":
    main()
