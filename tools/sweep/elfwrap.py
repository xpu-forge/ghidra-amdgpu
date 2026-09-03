#!/usr/bin/env python3
"""Wrap a flat block of candidate words in the smallest ELF llvm-objdump will
disassemble.

llvm-objdump has no raw-binary mode, and llvm-mc's `-disassemble` prints no
addresses or lengths -- so a word it decodes as a different length than
intended silently shifts every later line.  An ELF gives the oracle's own
`// ADDR: WORD...` comment back, which pins each decode to an offset and a
length and makes desynchronisation visible instead of invisible.
"""
import struct

EM_AMDGPU = 224

# e_flags EF_AMDGPU_MACH values (llvm/BinaryFormat/ELF.h).  Only the six
# subtargets that have an LLVM disassembler are listed: gfx700 has none.
# e_flags EF_AMDGPU_MACH values.  Read out of llvm-readobj 18 rather than out
# of a header: every value below was written into an ELF and read back, and
# only the ones it named are here.  gfx700..gfx705 are absent on purpose --
# LLVM has no disassembler for them, so they cannot serve as an oracle.
MACH = {
    "gfx801": 0x28,
    "gfx802": 0x29,
    "gfx803": 0x2A,
    "gfx805": 0x3C,
    "gfx810": 0x2B,
    "gfx900": 0x2C,
    "gfx902": 0x2D,
    "gfx904": 0x2E,
    "gfx906": 0x2F,
    "gfx908": 0x30,
    "gfx909": 0x31,
    "gfx90c": 0x32,
    "gfx90a": 0x3F,
    "gfx940": 0x40,
    "gfx941": 0x4B,
    "gfx942": 0x4C,
    "gfx1010": 0x33,
    "gfx1011": 0x34,
    "gfx1012": 0x35,
    "gfx1013": 0x42,
    "gfx1030": 0x36,
    "gfx1031": 0x37,
    "gfx1032": 0x38,
    "gfx1033": 0x39,
    "gfx1034": 0x3E,
    "gfx1035": 0x3D,
    "gfx1036": 0x45,
    "gfx1100": 0x41,
    "gfx1101": 0x46,
    "gfx1102": 0x47,
    "gfx1103": 0x44,
}

# Which hardware subtargets each SLEIGH variant is declared to serve
# (amdgpu.ldefs).  One .sla renders for all of them, so an encoding only one
# of them defines is still an encoding that variant has to decode.
SERVES = {
    "gfx803": ["gfx801", "gfx802", "gfx803", "gfx805", "gfx810"],
    "gfx900": ["gfx900", "gfx902", "gfx904", "gfx906", "gfx908", "gfx909", "gfx90c"],
    "gfx90a": ["gfx90a"],
    "gfx942": ["gfx940", "gfx941", "gfx942"],
    "gfx1030": [
        "gfx1010",
        "gfx1011",
        "gfx1012",
        "gfx1013",
        "gfx1030",
        "gfx1031",
        "gfx1032",
        "gfx1033",
        "gfx1034",
        "gfx1035",
        "gfx1036",
    ],
    "gfx1100": ["gfx1100", "gfx1101", "gfx1102", "gfx1103"],
}


def build(code, mach_flags):
    shstr = b"\0.text\0.shstrtab\0"
    ehsize, shentsize = 64, 64
    code_off = ehsize
    shstr_off = code_off + len(code)
    sh_off = (shstr_off + len(shstr) + 15) & ~15
    ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), 2, 1, 1, 64, 1]) + b"\0" * 7
    eh = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        1,  # e_type = ET_REL
        EM_AMDGPU,
        1,
        0,
        0,
        sh_off,
        mach_flags,
        ehsize,
        56,
        0,
        shentsize,
        3,
        2,
    )

    def sh(name, typ, flags, addr, off, size, align):
        return struct.pack(
            "<IIQQQQIIQQ", name, typ, flags, addr, off, size, 0, 0, align, 0
        )

    sections = (
        sh(0, 0, 0, 0, 0, 0, 0)
        + sh(1, 1, 0x6, 0, code_off, len(code), 4)  # .text  ALLOC|EXECINSTR
        + sh(7, 3, 0, 0, shstr_off, len(shstr), 1)  # .shstrtab
    )
    out = bytearray(eh)
    out += code
    out += shstr
    out += b"\0" * (sh_off - len(out))
    out += sections
    return bytes(out)


def write(path, code, variant):
    open(path, "wb").write(build(code, MACH[variant]))
