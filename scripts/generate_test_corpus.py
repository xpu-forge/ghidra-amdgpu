#!/usr/bin/env python3
"""
Generate test AMD GPU code objects for testing the Ghidra module.

Creates synthetic code object ELF files with known instruction bytes
for testing the loader and disassembler.
"""

import os
import struct


def create_synthetic_code_object(output_dir):
    """
    Create a minimal synthetic AMD GPU code object ELF with known instruction bytes.
    Uses gfx1100 (RDNA 3) encoding.
    """
    co_path = os.path.join(output_dir, "synthetic_test.co")

    # Known gfx1100 instruction encodings (32-bit each):
    # SOP2: S_ADD_U32 S0, S0, S1    -> [31:30]=10, op=0x00
    # SOPP: S_NOP 0                   -> [31:23]=101111111, op=0x00
    # SOPP: S_ENDPGM                  -> [31:23]=101111111, op=0x01
    # SOPP: S_BARRIER                 -> [31:23]=101111111, op=0x0A
    instructions = [
        0x80000100,  # S_ADD_U32 S0, S0, S1
        0xBF800000,  # S_NOP 0
        0xBF8A0000,  # S_BARRIER
        0xBF810000,  # S_ENDPGM
    ]

    # Build instruction bytes (each is 4 bytes, little-endian)
    code = b""
    for instr in instructions:
        code += struct.pack("<I", instr)

    # String table
    strtab = b"\x00.text.test_kernel\x00.shstrtab\x00"

    # Compute offsets
    elf_hdr_size = 64
    code_offset = elf_hdr_size
    strtab_offset = code_offset + len(code)
    sh_offset = strtab_offset + len(strtab)
    padding = b""
    while sh_offset % 8 != 0:
        padding += b"\x00"
        sh_offset += 1

    # ELF64 Header
    elf_header = bytearray(64)
    elf_header[0:4] = b"\x7fELF"
    elf_header[4] = 2  # ELFCLASS64
    elf_header[5] = 1  # ELFDATA2LSB
    elf_header[6] = 1  # EV_CURRENT
    elf_header[7] = 0x40  # ELFOSABI_AMDGPU_HSA
    struct.pack_into("<H", elf_header, 16, 2)  # e_type = ET_EXEC
    struct.pack_into("<H", elf_header, 18, 224)  # e_machine = EM_AMDGPU
    struct.pack_into("<I", elf_header, 20, 1)  # e_version
    struct.pack_into("<Q", elf_header, 24, 0)  # e_entry
    struct.pack_into("<Q", elf_header, 32, 0)  # e_phoff
    struct.pack_into("<Q", elf_header, 40, sh_offset)  # e_shoff
    struct.pack_into("<I", elf_header, 48, 0x43)  # e_flags = EF_AMDGPU_MACH_GFX1100
    struct.pack_into("<H", elf_header, 52, 64)  # e_ehsize
    struct.pack_into("<H", elf_header, 58, 64)  # e_shentsize
    struct.pack_into("<H", elf_header, 60, 3)  # e_shnum
    struct.pack_into("<H", elf_header, 62, 2)  # e_shstrndx

    # Section headers
    sh_null = bytearray(64)

    sh_text = bytearray(64)
    struct.pack_into("<I", sh_text, 0, 1)  # sh_name
    struct.pack_into("<I", sh_text, 4, 1)  # SHT_PROGBITS
    struct.pack_into("<Q", sh_text, 8, 0x6)  # ALLOC | EXECINSTR
    struct.pack_into("<Q", sh_text, 16, 0)  # sh_addr
    struct.pack_into("<Q", sh_text, 24, code_offset)  # sh_offset
    struct.pack_into("<Q", sh_text, 32, len(code))  # sh_size
    struct.pack_into("<Q", sh_text, 56, 4)  # sh_addralign

    sh_shstrtab = bytearray(64)
    name_offset = strtab.index(b".shstrtab")
    struct.pack_into("<I", sh_shstrtab, 0, name_offset)
    struct.pack_into("<I", sh_shstrtab, 4, 3)  # SHT_STRTAB
    struct.pack_into("<Q", sh_shstrtab, 24, strtab_offset)
    struct.pack_into("<Q", sh_shstrtab, 32, len(strtab))

    with open(co_path, "wb") as f:
        f.write(bytes(elf_header))
        f.write(code)
        f.write(strtab)
        f.write(padding)
        f.write(bytes(sh_null))
        f.write(bytes(sh_text))
        f.write(bytes(sh_shstrtab))

    print(
        f"  Created synthetic code object: {co_path} "
        f"({os.path.getsize(co_path)} bytes)"
    )
    return True


def main():
    output_dir = os.path.join(
        os.path.dirname(os.path.dirname(__file__)), "test", "code_objects"
    )
    os.makedirs(output_dir, exist_ok=True)

    print("=== Generating test corpus ===")
    print(f"Output directory: {output_dir}")
    print()

    print("Creating synthetic test code object:")
    create_synthetic_code_object(output_dir)

    print("\n=== Corpus generation complete ===")


if __name__ == "__main__":
    main()
