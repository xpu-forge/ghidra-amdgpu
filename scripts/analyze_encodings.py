#!/usr/bin/env python3
"""
Parse llvm-objdump disassembly output to build an instruction encoding database.
Maps: hex encoding -> (mnemonic, operands, encoding format)

Usage:
    llvm-objdump -d test.co > test.dis
    python3 analyze_encodings.py test.dis
"""

import re
import sys
from collections import defaultdict

# Encoding format detection based on high bits of first DWORD
ENCODING_FORMATS = {
    # 32-bit formats
    (0x80, 0x9F): "SOP2",
    (0xBE, 0xBE): "SOP1",
    (0xBF, 0xBF): "SOPP",
    (0xB0, 0xB5): "SOPK",
    (0xB6, 0xB7): "SOPC",
    # VOP 32-bit
    (0x00, 0x3F): "VOP2",
    (0x40, 0x5F): "VOP2",  # VOP2 with literal
    (0x7E, 0x7F): "VOP1",
    (0x7C, 0x7D): "VOPC",
    # VOPD
    (0xC8, 0xCA): "VOPD",
    # 64-bit formats
    (0xD4, 0xD5): "VOP3",
    (0xD6, 0xD7): "VOP3",
    (0xCC, 0xCD): "VOP3P",
    (0xDC, 0xDC): "FLAT/GLOBAL",
    (0xD8, 0xDB): "DS",
    (0xE0, 0xE1): "BUFFER",
    (0xF4, 0xF5): "SMEM",
}


def detect_encoding_format(dword):
    """Determine the encoding format from the high byte of the first DWORD."""
    high_byte = (dword >> 24) & 0xFF
    for (lo, hi), fmt in ENCODING_FORMATS.items():
        if lo <= high_byte <= hi:
            return fmt
    return "UNKNOWN"


def is_64bit_format(fmt):
    """Return True if the encoding format uses two DWORDs."""
    return fmt in ("VOP3", "VOP3P", "FLAT/GLOBAL", "DS", "BUFFER", "SMEM")


def extract_opcode_bits(dword, fmt):
    """Extract the opcode field bits based on encoding format."""
    if fmt == "SOP2":
        return (dword >> 23) & 0x7F
    elif fmt == "SOP1":
        return (dword >> 8) & 0xFF
    elif fmt == "SOPP":
        return (dword >> 16) & 0x7F
    elif fmt == "SOPK":
        return (dword >> 23) & 0x1F
    elif fmt == "SOPC":
        return (dword >> 23) & 0x7F
    elif fmt == "VOP2":
        return (dword >> 25) & 0x3F
    elif fmt == "VOP1":
        return (dword >> 9) & 0xFF
    elif fmt == "VOPC":
        return (dword >> 17) & 0xFF
    elif fmt == "VOP3" or fmt == "VOP3P":
        return (dword >> 16) & 0x1FF
    elif fmt == "VOPD":
        return (dword >> 22) & 0x1F  # OpX field
    elif fmt == "FLAT/GLOBAL":
        return (dword >> 18) & 0x7F
    elif fmt == "DS":
        return (dword >> 18) & 0xFF
    elif fmt == "BUFFER":
        return (dword >> 18) & 0xFF
    elif fmt == "SMEM":
        return (dword >> 18) & 0x3F
    return 0


def parse_llvm_objdump(dis_path):
    """Parse llvm-objdump -d output to extract instruction encodings."""
    encodings = []

    with open(dis_path, "r") as f:
        lines = f.readlines()

    for line in lines:
        # Match: \t<mnemonic> <operands> // <addr>: <hex1> [<hex2>]
        m = re.match(
            r"\t(\S+)\s*(.*?)\s*//\s*([0-9A-Fa-f]+):\s+"
            r"([0-9A-Fa-f]+)(?:\s+([0-9A-Fa-f]+))?",
            line,
        )
        if not m:
            continue

        mnemonic = m.group(1)
        operands = m.group(2).strip()
        addr = int(m.group(3), 16)
        hex1 = int(m.group(4), 16)
        hex2 = int(m.group(5), 16) if m.group(5) else None

        fmt = detect_encoding_format(hex1)
        opcode = extract_opcode_bits(hex1, fmt)

        encodings.append(
            {
                "addr": addr,
                "mnemonic": mnemonic,
                "operands": operands,
                "hex1": hex1,
                "hex2": hex2,
                "format": fmt,
                "opcode": opcode,
            }
        )

    return encodings


def analyze_opcode_bits(encodings):
    """Analyze bit patterns grouped by mnemonic to identify opcode fields."""
    by_mnemonic = defaultdict(list)
    for enc in encodings:
        # Group by base mnemonic (strip _e32, _e64 suffixes)
        base = enc["mnemonic"]
        base = re.sub(r"_e(32|64)$", "", base)
        by_mnemonic[base].append(enc)

    print(
        f"Found {len(by_mnemonic)} unique base mnemonics "
        f"across {len(encodings)} instructions\n"
    )

    # Group by encoding format for summary
    by_format = defaultdict(set)
    for mnem, instances in by_mnemonic.items():
        fmt = instances[0]["format"]
        by_format[fmt].add(mnem)

    print("=== Encoding Format Summary ===")
    for fmt in sorted(by_format.keys()):
        mnems = sorted(by_format[fmt])
        print(f"\n{fmt}: {len(mnems)} mnemonics")
        for m in mnems:
            count = len(by_mnemonic[m])
            opc = by_mnemonic[m][0]["opcode"]
            print(f"  {m:40s} opcode=0x{opc:03X}  ({count} instances)")

    print("\n=== Detailed Analysis ===\n")

    for mnemonic, instances in sorted(by_mnemonic.items(), key=lambda x: -len(x[1])):
        by_mnemonic.items(), key=lambda x: -len(x[1])
    ):
        fmt = instances[0]["format"]
        opc = instances[0]["opcode"]

        print(f"{mnemonic}: {len(instances)} instances  [{fmt}]")
        print(f"  opcode = 0x{opc:03X}")

        # Find constant bits across all instances
        all_hex1 = [inst["hex1"] for inst in instances]
        constant_mask = 0xFFFFFFFF
        for h in all_hex1[1:]:
            constant_mask &= ~(all_hex1[0] ^ h)

        variable_mask = ~constant_mask & 0xFFFFFFFF
        if variable_mask:
            print(f"  constant mask = 0x{constant_mask:08X}")
            print(f"  variable mask = 0x{variable_mask:08X}")

        # Show a few examples
        for inst in instances[:3]:
            hex_str = f"0x{inst['hex1']:08X}"
            if inst["hex2"] is not None:
                hex_str += f" 0x{inst['hex2']:08X}"
            print(f"    {inst['mnemonic']:30s} {inst['operands']}")
            print(f"      {hex_str}")

        print()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 analyze_encodings.py <llvm_objdump_output>")
        sys.exit(1)

    encodings = parse_llvm_objdump(sys.argv[1])
    print(f"Parsed {len(encodings)} instructions\n")
    analyze_opcode_bits(encodings)
