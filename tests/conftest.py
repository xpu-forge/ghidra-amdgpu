"""Shared pytest fixtures for ghidra-amdgpu tests."""

import os

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def test_code_object():
    """Path to the synthetic test code object."""
    path = os.path.join(PROJECT_ROOT, "test", "code_objects", "synthetic_test.co")
    if not os.path.isfile(path):
        pytest.skip("Test code object not found (run generate_test_corpus.py first)")
    return path
