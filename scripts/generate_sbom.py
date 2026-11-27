#!/usr/bin/env python3
"""
Generate a CycloneDX 1.5 SBOM for ghidra-amdgpu.

Lists the runtime, compile-time and build dependencies of the extension.
Development-only tools (pytest, pre-commit and the linters) are not listed:
nothing from them is built into or shipped with the extension.
Output: CycloneDX JSON to stdout or file.

The component version is read from the repository: the nearest `v*` git tag
(`git describe`, a fixed command with no user input), with the leading "v"
removed. Pass --version to override it.

Usage:
    python3 scripts/generate_sbom.py > sbom.cdx.json
    python3 scripts/generate_sbom.py -o dist/sbom.cdx.json
"""

import argparse
import json
import os
import shutil
import subprocess  # nosec B404
import uuid
from datetime import datetime, timezone

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LICENSE_ID = "AGPL-3.0-or-later"
PURL_BASE = "pkg:github/xpu-forge/ghidra-amdgpu"


def repo_version():
    """Return the version from the nearest v* tag, or None if there is none."""
    git = shutil.which("git")
    if git is None:
        return None
    try:
        out = subprocess.run(  # nosec B603
            [git, "describe", "--tags", "--match", "v[0-9]*"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None
    return out[1:] if out.startswith("v") else out or None


def build_sbom(version=None):
    """Build the complete SBOM structure."""
    if version is None:
        version = repo_version()
    if not version:
        raise SystemExit(
            "generate_sbom.py: no version: no v* tag found; pass --version"
        )
    components = []

    # Compile-time: Ghidra framework JARs
    ghidra_framework = [
        ("Generic", "Ghidra core utilities"),
        ("Utility", "Ghidra utility classes"),
        ("SoftwareModeling", "Ghidra program model and Sleigh engine"),
        ("DB", "Ghidra database layer"),
        ("Docking", "Ghidra docking framework"),
        ("Project", "Ghidra project management"),
        ("Help", "Ghidra help system"),
        ("Gui", "Ghidra GUI framework"),
    ]
    for name, desc in ghidra_framework:
        components.append(
            {
                "type": "framework",
                "group": "ghidra.framework",
                "name": name,
                "description": desc,
                "scope": "required",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "purl": f"pkg:github/NationalSecurityAgency/ghidra#Ghidra/Framework/{name}",
            }
        )

    # Compile-time: Ghidra feature JARs
    ghidra_features = [
        ("Base", "Ghidra base features including ELF loader and analysis"),
        ("Decompiler", "Ghidra decompiler engine"),
    ]
    for name, desc in ghidra_features:
        components.append(
            {
                "type": "framework",
                "group": "ghidra.features",
                "name": name,
                "description": desc,
                "scope": "required",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "purl": f"pkg:github/NationalSecurityAgency/ghidra#Ghidra/Features/{name}",
            }
        )

    # Runtime: Python standard library
    components.append(
        {
            "type": "platform",
            "name": "CPython",
            "version": "3.9+",
            "description": "Python interpreter (scripts use only standard library)",
            "scope": "optional",
            "licenses": [{"license": {"id": "PSF-2.0"}}],
            "purl": "pkg:generic/python@3.9",
        }
    )

    # Build tools
    components.append(
        {
            "type": "application",
            "name": "Gradle",
            "version": "8.5+",
            "description": "Build tool (uses Ghidra's buildExtension.gradle)",
            "scope": "excluded",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
            "purl": "pkg:generic/gradle",
        }
    )
    components.append(
        {
            "type": "platform",
            "name": "OpenJDK",
            "version": "25",
            "description": "Java Development Kit (required for compilation and runtime)",
            "scope": "required",
            "licenses": [{"expression": "GPL-2.0-only WITH Classpath-exception-2.0"}],
            "purl": "pkg:generic/openjdk@25",
        }
    )

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [
                {
                    "vendor": "ghidra-amdgpu",
                    "name": "generate_sbom.py",
                    "version": "1.0",
                }
            ],
            "authors": [{"name": "Christopher Wright"}],
            "component": {
                "type": "application",
                "name": "ghidra-amdgpu",
                "version": version,
                "description": "Ghidra processor module for AMD GPU (RDNA/CDNA) "
                "binary disassembly and decompilation",
                "licenses": [{"license": {"id": LICENSE_ID}}],
                "supplier": {"name": "Christopher Wright"},
                "purl": f"{PURL_BASE}@{version}",
            },
        },
        "components": components,
    }

    return sbom


def main():
    parser = argparse.ArgumentParser(
        description="Generate CycloneDX SBOM for ghidra-amdgpu"
    )
    parser.add_argument("-o", "--output", help="Output file (default: stdout)")
    parser.add_argument(
        "--version",
        default=None,
        help="Version string (default: nearest v* git tag, without the 'v')",
    )
    args = parser.parse_args()

    sbom = build_sbom(args.version)
    output = json.dumps(sbom, indent=2)

    if args.output:
        with open(args.output, "w") as f:
            f.write(output)
            f.write("\n")
        print(f"SBOM written to {args.output} ({len(sbom['components'])} components)")
    else:
        print(output)


if __name__ == "__main__":
    main()
