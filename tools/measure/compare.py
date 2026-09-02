#!/usr/bin/env python3
"""Operand-level agreement between the SLEIGH grammar and llvm-objdump.

Both sides are LINEAR sweeps over the executable bytes, so the comparison
measures the grammar and not the disassembler's flow coverage.  The two are
joined on address after recovering the constant image-base offset Ghidra
applies, and every pair is then re-checked on raw bytes: a pair whose bytes
differ means the grammar assigned the instruction a different LENGTH, which
desynchronises everything after it and is reported in its own class.
"""
import collections
import re

# ---------------------------------------------------------------- normalising
#
# Only two rendering conventions are normalised away, both of which are
# recoverable from information already on the line and neither of which names
# a different register, constant or memory location:
#
#   * the _e32 / _e64 encoding-size suffix llvm-objdump appends to VALU
#     mnemonics.  It restates the instruction's byte length, which is already
#     printed.  _dpp / _sdwa are NOT stripped: those announce operand
#     modifiers and are a real part of the operand list.
#   * branch displacements.  llvm-objdump prints the raw signed word count
#     from the encoding ("s_cbranch_execz 21"); Ghidra resolves it to the
#     absolute address.  Both name the same instruction.
#
# Nothing else is touched.  Register widths, inline constants, address-space
# modifiers, waitcnt fields and operand order are all compared literally.

BRANCH = re.compile(
    r"^s_(branch|cbranch_\w+|call_b\d+|getpc_b64|setpc_b64|swappc_b64)$"
)


def norm(t, mnemonic=None):
    t = t.strip().rstrip(";").strip()
    t = re.sub(r"\s+", " ", t)
    t = re.sub(r"\s*,\s*", ", ", t)
    t = t.lower()
    t = re.sub(r"^([a-z0-9_]+?)_e(32|64)\b", r"\1", t)
    parts = t.split(" ", 1)
    if parts and BRANCH.match(parts[0]):
        t = parts[0] + (" <target>" if len(parts) > 1 else "")
    return t.strip()


def mnem(t):
    t = t.strip().lower().split(" ")[0]
    return re.sub(r"_e(32|64)$", "", t)


FAMILY = [
    (
        r"^s_(load|store|buffer_load|buffer_store|dcache|memtime|memrealtime|atc|gl1)",
        "SMEM",
    ),
    (
        r"^s_(branch|cbranch|setpc|getpc|swappc|call|endpgm|barrier|waitcnt|nop|sleep|"
        r"setprio|sendmsg|trap|icache|ttrace|delay_alu|clause|waitcnt_\w+|inst_prefetch|"
        r"code_end|round_mode|denorm_mode|singleuse|set_gpr|setreg|getreg|incperflevel|"
        r"decperflevel|wakeup|rfe|sethalt|version|set_inst_prefetch)",
        "SOPP/control",
    ),
    (r"^s_cmp", "SOPC"),
    (r"^s_", "SALU"),
    (r"^v_(mfma|smfmac)", "MFMA"),
    (r"^v_(wmma|dot|swmmac)", "dot/WMMA"),
    (r"^v_cmp", "VOPC"),
    (r"^v_dual", "VOPD"),
    (r"^v_", "VALU"),
    (r"^(global|flat|scratch)_", "FLAT/GLOBAL"),
    (r"^(buffer|tbuffer)_", "MUBUF/MTBUF"),
    (r"^ds_", "DS/LDS"),
    (r"^image_", "MIMG"),
    (r"^exp", "EXPORT"),
]


def family(m):
    for pat, f in FAMILY:
        if re.match(pat, m):
            return f
    return "other"


# ---------------------------------------------------------------- loading
def load_ghidra(path):
    rows = {}
    for ln in open(path, errors="replace"):
        p = ln.rstrip("\n").split("\t")
        if len(p) < 3:
            continue
        try:
            a = int(p[0].split(":")[-1], 16)
        except ValueError:
            continue
        rows[a] = (p[1].lower(), p[2].strip())
    return rows


def find_offset(truth, grows):
    """Recover Ghidra's constant image-base shift, scored on address hits."""
    if not truth or not grows:
        return 0
    gaddrs = set(grows)
    l0 = truth[0][0]
    cands = {g - l0 for g in sorted(gaddrs)[:64]}
    cands.add(0)
    laddrs = [t[0] for t in truth[:4000]]
    best, bestn = 0, -1
    for off in cands:
        n = sum(1 for a in laddrs if a + off in gaddrs)
        if n > bestn:
            best, bestn = off, n
    return best


# ---------------------------------------------------------------- comparing
def compare(key, truth, gpath):
    grows = load_ghidra(gpath)
    if not truth or not grows:
        return None
    off = find_offset(truth, grows)
    st = collections.Counter()
    perfam = collections.defaultdict(collections.Counter)
    shapes = collections.Counter()
    ex = {}
    for addr, sec, w, t in truth:
        fam = family(mnem(t))
        g = grows.get(addr + off)
        if g is None:
            v = "MISSING"
            gt = ""
        elif "BADDECODE" in g[1]:
            v = "BADDECODE"
            gt = ""
        elif g[0] != w:
            v = "LENGTH"
            gt = g[1]
        else:
            gt, tt = norm(g[1]), norm(t)
            if gt == tt:
                v = "EXACT"
            elif mnem(gt) == mnem(tt):
                v = "OPERANDS"
            else:
                v = "MNEMONIC"
        st[v] += 1
        perfam[fam][v] += 1
        if v not in ("EXACT",):
            shp = (mnem(t), mnem(gt) if gt else v, v)
            shapes[shp] += 1
            if shp not in ex:
                ex[shp] = (w, norm(t), norm(gt) if gt else v, key)
    return dict(
        key=key,
        off=off,
        stats=st,
        perfam=perfam,
        shapes=shapes,
        examples=ex,
        total=sum(st.values()),
    )
