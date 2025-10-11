"""Shared pytest fixtures for ghidra-amdgpu tests."""

import os
import sys

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "scripts"))


@pytest.fixture
def test_code_object():
    """Path to the synthetic test code object."""
    path = os.path.join(PROJECT_ROOT, "test", "code_objects", "synthetic_test.co")
    if not os.path.isfile(path):
        pytest.skip("Test code object not found (run generate_test_corpus.py first)")
    return path


@pytest.fixture
def synthetic_code_object(tmp_path):
    """Generate and return path to a fresh synthetic test code object."""
    from generate_test_corpus import create_synthetic_code_object

    create_synthetic_code_object(str(tmp_path))
    path = tmp_path / "synthetic_test.co"
    assert path.exists(), "Failed to generate synthetic code object"
    return str(path)


@pytest.fixture
def saxpy_code_object():
    """Path to saxpy_gfx1100.co test code object."""
    path = os.path.join(PROJECT_ROOT, "test", "code_objects", "saxpy_gfx1100.co")
    if not os.path.isfile(path):
        pytest.skip("saxpy_gfx1100.co not found")
    return path


@pytest.fixture
def saxpy_disassembly():
    """Path to saxpy_gfx1100.dis disassembly file."""
    path = os.path.join(PROJECT_ROOT, "test", "hip", "saxpy_gfx1100.dis")
    if not os.path.isfile(path):
        pytest.skip("saxpy_gfx1100.dis not found")
    return path
