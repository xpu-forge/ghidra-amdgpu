"""Tests for scripts/generate_sbom.py."""

import json
import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "scripts"))
from generate_sbom import build_sbom  # noqa: E402


class TestSbomGeneration:
    """Unit tests for SBOM generation."""

    def test_sbom_structure(self):
        """SBOM should have required CycloneDX fields."""
        sbom = build_sbom("0.1.0")
        assert sbom["bomFormat"] == "CycloneDX"
        assert sbom["specVersion"] == "1.5"
        assert "serialNumber" in sbom
        assert "metadata" in sbom
        assert "components" in sbom

    def test_sbom_metadata(self):
        """Metadata should reference ghidra-amdgpu."""
        sbom = build_sbom("2.0.0")
        component = sbom["metadata"]["component"]
        assert component["name"] == "ghidra-amdgpu"
        assert component["version"] == "2.0.0"
        assert component["licenses"][0]["license"]["id"] == "AGPL-3.0-or-later"
        assert component["purl"] == "pkg:github/xpu-forge/ghidra-amdgpu@2.0.0"

    def test_sbom_has_components(self):
        """SBOM should list build and runtime components."""
        sbom = build_sbom("0.1.0")
        assert len(sbom["components"]) > 0
        names = [c["name"] for c in sbom["components"]]
        assert "OpenJDK" in names
        assert "Gradle" in names

    def test_sbom_json_serializable(self):
        """SBOM should serialize to valid JSON."""
        sbom = build_sbom("0.1.0")
        output = json.dumps(sbom)
        parsed = json.loads(output)
        assert parsed["bomFormat"] == "CycloneDX"

    def test_sbom_version_from_repo(self, monkeypatch):
        """Without an explicit version, the version comes from the git tag."""
        import generate_sbom

        monkeypatch.setattr(generate_sbom, "repo_version", lambda: "9.8.7")
        sbom = generate_sbom.build_sbom()
        assert sbom["metadata"]["component"]["version"] == "9.8.7"
