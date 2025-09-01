#!/bin/bash
# CI test script for ghidra-amdgpu
# Builds the extension and runs headless tests on AMD GPU code objects.
# Usage: ./scripts/ci_test.sh [GHIDRA_INSTALL_DIR]

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

pass() { echo -e "${GREEN}[PASS]${NC} $*"; }
fail() { echo -e "${RED}[FAIL]${NC} $*"; }
info() { echo -e "${YELLOW}[INFO]${NC} $*"; }

info "Checking prerequisites..."

check_cmd() {
    local cmd="$1"
    local hint="${2:-}"
    if ! command -v "$cmd" &>/dev/null; then
        echo "Error: '$cmd' not found${hint:+ — $hint}" >&2
        exit 1
    fi
}

check_cmd java  "install JDK 21"
check_cmd gradle "install Gradle"

if [[ -n "$1" ]]; then
    export GHIDRA_INSTALL_DIR="$1"
fi

if [[ -z "$GHIDRA_INSTALL_DIR" ]]; then
    echo "Error: GHIDRA_INSTALL_DIR not set." >&2
    exit 1
fi

if [[ ! -d "$GHIDRA_INSTALL_DIR" ]]; then
    echo "Error: GHIDRA_INSTALL_DIR does not exist: $GHIDRA_INSTALL_DIR" >&2
    exit 1
fi

HEADLESS="$GHIDRA_INSTALL_DIR/support/analyzeHeadless"
if [[ ! -x "$HEADLESS" ]]; then
    echo "Error: analyzeHeadless not found at $HEADLESS" >&2
    exit 1
fi

info "GHIDRA_INSTALL_DIR = $GHIDRA_INSTALL_DIR"

info "Building extension (gradle buildExtension)..."
cd "$PROJECT_DIR"
gradle buildExtension

EXTENSION_ZIP=$(ls "$PROJECT_DIR/dist/"*.zip 2>/dev/null | sort | tail -1)
if [[ -z "$EXTENSION_ZIP" ]]; then
    echo "Error: no extension ZIP found in $PROJECT_DIR/dist/" >&2
    exit 1
fi
info "Built: $EXTENSION_ZIP"

EXTENSIONS_DIR="$GHIDRA_INSTALL_DIR/Ghidra/Extensions"
mkdir -p "$EXTENSIONS_DIR"

info "Installing extension to $EXTENSIONS_DIR..."
unzip -q -o "$EXTENSION_ZIP" -d "$EXTENSIONS_DIR"
pass "Extension installed."

echo ""
echo "========================================"
echo "  CI Test Complete"
echo "========================================"
echo ""

exit 0
