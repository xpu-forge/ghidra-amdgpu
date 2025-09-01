#!/usr/bin/env python3
"""
Generate a CycloneDX 1.5 SBOM for ghidra-amdgpu.

Enumerates all runtime, compile-time, build, test, and CI dependencies.
Output: CycloneDX JSON to stdout or file.

Usage:
    python3 scripts/generate_sbom.py > sbom.cdx.json
    python3 scripts/generate_sbom.py -o dist/sbom.cdx.json
"""

import argparse
import json
import uuid
from datetime import datetime, timezone


def build_sbom(version="1.0.0"):
    """Build the complete SBOM structure."""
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
            "purl": "pkg:generic/gradle",
        }
    )
    components.append(
        {
            "type": "platform",
            "name": "OpenJDK",
            "version": "21",
            "description": "Java Development Kit (required for compilation and runtime)",
            "scope": "required",
            "purl": "pkg:generic/openjdk@21",
        }
    )

    # Test dependencies
    components.append(
        {
            "type": "library",
            "name": "pytest",
            "version": "8.0+",
            "description": "Python test framework (test-time only)",
            "scope": "excluded",
            "purl": "pkg:pypi/pytest",
        }
    )

    # CI/CD tools
    ci_tools = [
        ("pre-commit", "Pre-commit hook framework"),
        ("black", "Python code formatter"),
        ("flake8", "Python linter"),
        ("isort", "Python import sorter"),
        ("bandit", "Python security linter"),
    ]
    for name, desc in ci_tools:
        components.append(
            {
                "type": "application",
                "name": name,
                "description": f"{desc} (CI/CD only, not shipped)",
                "scope": "excluded",
                "purl": f"pkg:pypi/{name}",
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
                "licenses": [{"license": {"id": "MIT"}}],
                "supplier": {"name": "Christopher Wright"},
                "purl": f"pkg:github/cwright7101/ghidra-amdgpu@{version}",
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
    parser.add_argument("--version", default="1.0.0", help="Version string")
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
