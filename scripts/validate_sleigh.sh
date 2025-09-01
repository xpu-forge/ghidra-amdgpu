#!/bin/bash
# Validates the Sleigh specification compiles without errors.
# Usage: ./scripts/validate_sleigh.sh

set -e

GHIDRA_DIR="${GHIDRA_INSTALL_DIR:-${HOME}/ghidra}"
SLEIGH="${GHIDRA_DIR}/support/sleigh"
LANG_DIR="$(dirname "$0")/../data/languages"

if [ ! -f "${SLEIGH}" ]; then
    echo "ERROR: Sleigh compiler not found at ${SLEIGH}"
    echo "Set GHIDRA_INSTALL_DIR environment variable"
    exit 1
fi

echo "=== Compiling AMD GPU Sleigh specification ==="
echo "Compiler: ${SLEIGH}"
echo "Language dir: ${LANG_DIR}"
echo ""

# Compile the Sleigh specification
"${SLEIGH}" -a "${LANG_DIR}" 2>&1

if [ $? -eq 0 ]; then
    echo ""
    echo "=== SUCCESS: Sleigh compilation completed ==="

    if [ -f "${LANG_DIR}/amdgpu_gfx1100.sla" ]; then
        echo "Generated: amdgpu_gfx1100.sla ($(wc -c < "${LANG_DIR}/amdgpu_gfx1100.sla") bytes)"
    fi
else
    echo ""
    echo "=== FAILED: Sleigh compilation had errors ==="
    exit 1
fi
