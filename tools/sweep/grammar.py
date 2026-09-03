#!/usr/bin/env python3
"""Read the SLEIGH sources back: tokens, fields, and every root constructor's
pattern constraints.

The sweep has to emit words that reach constructors, and the only authority on
what word reaches a constructor is the constructor's own pattern.  Rather than
restate the ISA encoding tables a third time -- they are already in the
generators and in the grammar -- this parses the grammar and inverts it.

Nothing here decodes: a Python model of the grammar would measure the model.
This only chooses which words to feed to the real one.
"""
import collections
import os
import re

LANG = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "data", "languages"
)
LANG = os.path.normpath(LANG)

# instr32 is dword 0 of an instruction, instr32ext dword 1, instr32ext2 dword 2.
TOKEN_WORD = {"instr32": 0, "instr32ext": 1, "instr32ext2": 2}


def parse_fields(path=None):
    """field name -> (word index, low bit, high bit)."""
    src = open(path or os.path.join(LANG, "amdgpu_base.sinc")).read()
    # Comments carry semicolons, and a semicolon closes a token block.
    src = re.sub(r"#[^\n]*", "", src)
    fields = {}
    for m in re.finditer(r"define\s+token\s+(\w+)\s*\(\s*32\s*\)(.*?);", src, re.S):
        tok, body = m.group(1), m.group(2)
        w = TOKEN_WORD[tok]
        for fm in re.finditer(r"^\s*(\w+)\s*=\s*\((\d+)\s*,\s*(\d+)\)", body, re.M):
            fields[fm.group(1)] = (w, int(fm.group(2)), int(fm.group(3)))
    return fields


def includes(spec):
    out = []
    for ln in open(os.path.join(LANG, spec)):
        m = re.match(r'\s*@include\s+"([^"]+)"', ln)
        if m:
            out.append(m.group(1))
    return out


# A constructor line: optional table name, ':', display, ' is ', pattern,
# then the body.  Display sections may contain quoted strings holding 'is',
# so the split looks for ' is ' outside quotes.
def split_is(text):
    q = False
    i = 0
    while i < len(text):
        c = text[i]
        if c == '"':
            q = not q
        elif not q and text.startswith(" is ", i):
            return text[:i], text[i + 4 :]
        i += 1
    return None, None


NUM = r"(?:0x[0-9a-fA-F]+|0b[01]+|\d+)"
EQ = re.compile(r"\b(\w+)\s*(=|!=)\s*(" + NUM + r")")
WORD = re.compile(r"\b[a-zA-Z_]\w*\b")


def num(s):
    return int(s, 0)


def _records(path):
    """Yield whole constructor records: SLEIGH lets one span several lines."""
    buf, depth, started = [], 0, False
    for ln in open(path):
        ln = ln.rstrip("\n")
        stripped = ln.split("#", 1)[0] if not buf else ln
        if not buf:
            if not re.match(r"^\w*:[^:=]", ln) or ln.lstrip().startswith("#"):
                continue
            buf = [ln]
            started = False
        else:
            buf.append(ln)
        joined = "\n".join(buf)
        depth = joined.count("{") - joined.count("}")
        started = started or "{" in joined
        if (started and depth <= 0) or (not started and "unimpl" in joined):
            yield joined
            buf, depth, started = [], 0, False
        elif len(buf) > 40:
            buf = []
    del stripped


def constructors(files):
    """Yield dicts for every constructor in the given .sinc files."""
    for fn in files:
        path = os.path.join(LANG, fn)
        if not os.path.isfile(path):
            continue
        for rec in _records(path):
            flat = " ".join(rec.split("\n"))
            m = re.match(r"^(\w*):(.*)$", flat)
            if not m:
                continue
            table = m.group(1)
            head, pat = split_is(flat)
            if pat is None:
                continue
            cut = len(pat)
            for marker in ("{", "unimpl"):
                k = pat.find(marker)
                if k >= 0:
                    cut = min(cut, k)
            pat = pat[:cut]
            disp = m.group(2)
            eqs, nes = {}, []
            for fm in EQ.finditer(pat):
                if fm.group(2) == "=":
                    eqs.setdefault(fm.group(1), num(fm.group(3)))
                else:
                    nes.append((fm.group(1), num(fm.group(3))))
            refs = set(WORD.findall(re.sub(EQ, " ", pat)))
            yield dict(
                file=fn,
                line=0,
                table=table,
                display=disp,
                mnemonic=head_symbol(disp),
                pattern=pat.strip(),
                eq=eqs,
                ne=nes,
                refs=refs,
                text=flat,
            )


def head_symbol(disp):
    """The first thing a constructor prints: a literal mnemonic, a quoted
    string, or the name of a sub-table that supplies one."""
    d = disp.strip().lstrip("^")
    m = re.match(r'"([^"]*)"', d)
    if m:
        return m.group(1).strip().lower()
    m = re.match(r"([A-Za-z_]\w*)", d)
    return m.group(1).lower() if m else ""


VARIANTS = ["gfx700", "gfx803", "gfx900", "gfx90a", "gfx942", "gfx1030", "gfx1100"]
MEASURABLE = ["gfx803", "gfx900", "gfx90a", "gfx942", "gfx1030", "gfx1100"]


def variant_files(v):
    return includes("amdgpu_%s.slaspec" % v)


def roots(v):
    """Root (instruction) constructors for one variant."""
    return [c for c in constructors(variant_files(v)) if not c["table"]]


def mnemonics(v):
    """Every mnemonic the variant can print.

    Most root constructors name their instruction directly.  A few -- the
    VOPD pairs, above all -- take it from a sub-table, so those sub-tables'
    own display strings are the mnemonics and have to be pulled in, or the
    grammar's declared surface is undercounted.
    """
    cs = list(constructors(variant_files(v)))
    bytable = collections.defaultdict(set)
    for c in cs:
        if c["table"]:
            bytable[c["table"]].add(c["mnemonic"])
    out = set()
    for c in cs:
        if c["table"]:
            continue
        h = c["mnemonic"]
        out |= bytable.get(h, {h})
    return {m for m in out if m}


if __name__ == "__main__":
    import sys

    f = parse_fields()
    print(f"{len(f)} token fields")
    allm = set()
    for v in VARIANTS:
        r = roots(v)
        ms = mnemonics(v)
        allm |= ms
        print(f"{v:8s} {len(r):5d} constructors  {len(ms):5d} mnemonics")
    print(f"union    {len(allm)} mnemonics")
    if len(sys.argv) > 1:
        v = sys.argv[1]
        cnt = collections.Counter(
            tuple(sorted(k for k in c["eq"] if k.endswith("_enc"))) for c in roots(v)
        )
        for k, n in cnt.most_common(60):
            print(n, k)
