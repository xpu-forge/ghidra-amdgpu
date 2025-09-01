"""Tests for scripts/extract_code_object.py."""

import os
import struct
import subprocess
import sys
import tempfile

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "extract_code_object.py")

sys.path.insert(0, os.path.join(PROJECT_ROOT, "scripts"))
from extract_code_object import find_code_objects_in_elf, is_amdgpu_elf  # noqa: E402


class TestIsAmdgpuElf:
    """Unit tests for is_amdgpu_elf function."""

    def test_valid_amdgpu_elf(self):
        """A minimal ELF header with EM_AMDGPU should return True."""
        header = bytearray(64)
        header[0:4] = b"\x7fELF"
        header[4] = 2
        header[5] = 1
        header[6] = 1
        struct.pack_into("<H", header, 18, 224)  # EM_AMDGPU
        assert is_amdgpu_elf(bytes(header))

    def test_non_amdgpu_elf(self):
        """An ELF with x86-64 machine type should return False."""
        header = bytearray(64)
        header[0:4] = b"\x7fELF"
        header[4] = 2
        header[5] = 1
        header[6] = 1
        struct.pack_into("<H", header, 18, 0x3E)  # x86-64
        assert not is_amdgpu_elf(bytes(header))

    def test_not_elf(self):
        """Random bytes should return False."""
        assert not is_amdgpu_elf(os.urandom(256))

    def test_too_short(self):
        """Data shorter than ELF header should return False."""
        assert not is_amdgpu_elf(b"\x7fELF")


class TestFindCodeObjects:
    """Tests for find_code_objects_in_elf function."""

    def test_find_embedded(self):
        """Should find an EM_AMDGPU ELF embedded in larger data."""
        prefix = os.urandom(128)
        header = bytearray(64)
        header[0:4] = b"\x7fELF"
        header[4] = 2
        header[5] = 1
        header[6] = 1
        struct.pack_into("<H", header, 18, 224)
        struct.pack_into("<Q", header, 40, 64)  # e_shoff
        struct.pack_into("<H", header, 58, 64)  # e_shentsize
        struct.pack_into("<H", header, 60, 1)  # e_shnum
        data = prefix + bytes(header) + os.urandom(256)
        results = find_code_objects_in_elf(data)
        assert len(results) == 1
        assert results[0]["offset"] == 128

    def test_no_embedded(self):
        """Random data should find nothing."""
        data = os.urandom(1024)
        results = find_code_objects_in_elf(data)
        assert len(results) == 0


class TestCLI:
    """Tests for the extract_code_object.py command-line interface."""

    def test_amdgpu_detection(self):
        """Running --list on an AMD GPU code object should mention it."""
        header = bytearray(64)
        header[0:4] = b"\x7fELF"
        header[4] = 2
        header[5] = 1
        header[6] = 1
        struct.pack_into("<H", header, 18, 224)

        with tempfile.NamedTemporaryFile(suffix=".co", delete=False) as tmp:
            tmp.write(bytes(header))
            tmp_path = tmp.name

        try:
            result = subprocess.run(
                [sys.executable, SCRIPT, tmp_path, "--list"],
                capture_output=True,
                text=True,
            )
            assert result.returncode == 0
            assert "AMD GPU code object" in result.stdout
        finally:
            os.unlink(tmp_path)

    def test_not_elf(self):
        """Running on a non-ELF file should fail."""
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tmp:
            tmp.write(b"Not an ELF file\n")
            tmp_path = tmp.name

        try:
            result = subprocess.run(
                [sys.executable, SCRIPT, tmp_path, "--list"],
                capture_output=True,
                text=True,
            )
            assert result.returncode != 0
        finally:
            os.unlink(tmp_path)
