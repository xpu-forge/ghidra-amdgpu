"""Tests for scripts/generate_test_corpus.py."""

import os
import struct
import sys
import tempfile

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "scripts"))
from generate_test_corpus import create_synthetic_code_object  # noqa: E402

EM_AMDGPU = 224


class TestCreateSyntheticCodeObject:
    """Tests for create_synthetic_code_object function."""

    def test_produces_valid_elf(self, tmp_path):
        """The synthetic code object should be a valid ELF file."""
        create_synthetic_code_object(str(tmp_path))
        co_path = tmp_path / "synthetic_test.co"
        assert co_path.exists()
        data = co_path.read_bytes()
        assert len(data) >= 64
        assert data[:4] == b"\x7fELF"

    def test_has_em_amdgpu(self, tmp_path):
        """The synthetic ELF should have EM_AMDGPU (224) machine type."""
        create_synthetic_code_object(str(tmp_path))
        co_path = tmp_path / "synthetic_test.co"
        data = co_path.read_bytes()
        machine = struct.unpack_from("<H", data, 18)[0]
        assert machine == EM_AMDGPU

    def test_text_section_exists(self, tmp_path):
        """The synthetic ELF should have a .text section that is executable."""
        create_synthetic_code_object(str(tmp_path))
        co_path = tmp_path / "synthetic_test.co"
        data = co_path.read_bytes()

        # Parse ELF header to find section headers
        assert data[4] == 2  # ELFCLASS64
        shoff = struct.unpack_from("<Q", data, 40)[0]
        shentsize = struct.unpack_from("<H", data, 58)[0]
        shnum = struct.unpack_from("<H", data, 60)[0]
        shstrndx = struct.unpack_from("<H", data, 62)[0]

        assert shnum >= 2  # at least null + .text
        assert shentsize == 64

        # Read shstrtab section header to find string table
        shstrtab_off = shoff + shstrndx * shentsize
        strtab_offset = struct.unpack_from("<Q", data, shstrtab_off + 24)[0]
        strtab_size = struct.unpack_from("<Q", data, shstrtab_off + 32)[0]
        strtab = data[strtab_offset : strtab_offset + strtab_size]

        # Find .text section
        found_text = False
        for i in range(shnum):
            sh_start = shoff + i * shentsize
            sh_name_idx = struct.unpack_from("<I", data, sh_start)[0]
            sh_flags = struct.unpack_from("<Q", data, sh_start + 8)[0]

            # Extract name from string table
            name_end = strtab.find(b"\x00", sh_name_idx)
            if name_end == -1:
                name_end = len(strtab)
            name = strtab[sh_name_idx:name_end].decode("ascii", errors="replace")

            if ".text" in name:
                found_text = True
                # Check SHF_EXECINSTR (0x4) is set
                assert sh_flags & 0x4, ".text section should be executable"
                # Check section has non-zero size
                sh_size = struct.unpack_from("<Q", data, sh_start + 32)[0]
                assert sh_size > 0, ".text section should contain instructions"
                break

        assert found_text, "No .text section found in synthetic ELF"

    def test_is_elfclass64(self, tmp_path):
        """The synthetic ELF should be 64-bit (ELFCLASS64)."""
        create_synthetic_code_object(str(tmp_path))
        co_path = tmp_path / "synthetic_test.co"
        data = co_path.read_bytes()
        assert data[4] == 2  # ELFCLASS64

    def test_is_little_endian(self, tmp_path):
        """The synthetic ELF should be little-endian (ELFDATA2LSB)."""
        create_synthetic_code_object(str(tmp_path))
        co_path = tmp_path / "synthetic_test.co"
        data = co_path.read_bytes()
        assert data[5] == 1  # ELFDATA2LSB
