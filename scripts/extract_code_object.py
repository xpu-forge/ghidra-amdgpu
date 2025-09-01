#!/usr/bin/env python3
"""
Extract AMD GPU code objects from host ELF binaries.

AMD GPU code objects are embedded in host binaries in sections like
.hip_fatbin or as offload bundles. This script extracts them for
analysis in Ghidra.

Usage:
    python3 extract_code_object.py input_binary [--list] [-o OUTPUT]
    python3 extract_code_object.py input.co --list
"""

import argparse
import os
import struct
import sys

ELF_MAGIC = b"\x7fELF"
EM_AMDGPU = 224
OFFLOAD_BUNDLER_MAGIC = b"__CLANG_OFFLOAD_BUNDLE__"


def is_amdgpu_elf(data):
    """Check if data starts with an ELF header for EM_AMDGPU."""
    if len(data) < 20 or data[:4] != ELF_MAGIC:
        return False
    machine = struct.unpack_from("<H", data, 18)[0]
    return machine == EM_AMDGPU


def find_code_objects_in_elf(data):
    """Scan data for embedded AMD GPU ELF code objects."""
    results = []
    start = 0
    while True:
        idx = data.find(ELF_MAGIC, start)
        if idx == -1:
            break
        if idx + 20 <= len(data):
            machine = struct.unpack_from("<H", data, idx + 18)[0]
            if machine == EM_AMDGPU:
                # Try to determine size from ELF header
                elf_class = data[idx + 4]
                if elf_class == 2 and idx + 64 <= len(data):  # 64-bit
                    shoff = struct.unpack_from("<Q", data, idx + 40)[0]
                    shnum = struct.unpack_from("<H", data, idx + 60)[0]
                    shentsize = struct.unpack_from("<H", data, idx + 58)[0]
                    size = shoff + shnum * shentsize if shoff > 0 else 0
                    if size == 0:
                        size = len(data) - idx
                    results.append(
                        {"offset": idx, "size": size, "class": "ELF64"}
                    )
                elif elf_class == 1 and idx + 52 <= len(data):  # 32-bit
                    shoff = struct.unpack_from("<I", data, idx + 32)[0]
                    shnum = struct.unpack_from("<H", data, idx + 48)[0]
                    shentsize = struct.unpack_from("<H", data, idx + 46)[0]
                    size = shoff + shnum * shentsize if shoff > 0 else 0
                    if size == 0:
                        size = len(data) - idx
                    results.append(
                        {"offset": idx, "size": size, "class": "ELF32"}
                    )
        start = idx + 1
    return results


def main():
    parser = argparse.ArgumentParser(
        description="Extract AMD GPU code objects from host binaries",
    )
    parser.add_argument("input", help="Input file (host binary or code object)")
    parser.add_argument(
        "--list", action="store_true", help="List code objects without extracting"
    )
    parser.add_argument("-o", "--output", help="Output code object file")
    args = parser.parse_args()

    with open(args.input, "rb") as f:
        data = f.read()

    # Check if input is already an AMD GPU code object
    if is_amdgpu_elf(data):
        if args.list:
            print(
                f"'{args.input}' is an AMD GPU code object (EM_AMDGPU). "
                "Import it directly into Ghidra."
            )
            sys.exit(0)
        else:
            print(
                f"Error: '{args.input}' is already an AMD GPU code object. "
                "Import it directly into Ghidra with AmdgpuLoader.",
                file=sys.stderr,
            )
            sys.exit(1)

    # Scan for embedded code objects
    code_objects = find_code_objects_in_elf(data)

    if not code_objects:
        print("No AMD GPU code objects found in input file.", file=sys.stderr)
        sys.exit(1)

    if args.list:
        print(f"Found {len(code_objects)} AMD GPU code object(s) in '{args.input}':")
        for i, co in enumerate(code_objects):
            print(
                f"  [{i}] {co['class']} at offset 0x{co['offset']:x} "
                f"({co['size']} bytes)"
            )
        sys.exit(0)

    # Extract the first (or largest) code object
    best = max(code_objects, key=lambda x: x["size"])
    co_data = data[best["offset"] : best["offset"] + best["size"]]

    output = args.output or os.path.splitext(args.input)[0] + ".co"
    with open(output, "wb") as f:
        f.write(co_data)

    print(
        f"Extracted {best['class']} code object: {output} ({len(co_data)} bytes) "
        f"from offset 0x{best['offset']:x}"
    )


if __name__ == "__main__":
    main()
