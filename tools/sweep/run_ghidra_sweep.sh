#!/bin/bash
# Decode one chunk of candidate slots with the private Ghidra install.
#   $1 = chunk .bin path   $2 = SLEIGH variant
#
# $AMDGPU_GHIDRA must be a Ghidra install that is YOURS.  Deliberately no
# ${GHIDRA_HOME:-...} default: that silently redirects to a shared system
# install and produces a convincing but false "my change had no effect".
set -u
GA="${AMDGPU_GHIDRA:?set AMDGPU_GHIDRA to YOUR OWN Ghidra install}"
BIN="$1"; VAR="$2"
OUT="${BIN%.bin}.ghidra"
[ -s "$OUT" ] && { echo "CACHED $BIN"; exit 0; }
PROJ=$(mktemp -d "$(dirname "$BIN")/proj.XXXXXX")
SWEEP_OUT="$OUT" SWEEP_STRIDE=16 "$GA/support/analyzeHeadless" "$PROJ" p \
    -import "$BIN" -processor "AMDGPU:LE:64:$VAR" -cspec amdhsa \
    -loader BinaryLoader -loader-baseAddr 0 -noanalysis \
    -scriptPath "$(cd "$(dirname "$0")" && pwd)" -postScript SweepDecode.java \
    -deleteProject > "$OUT.log" 2>&1
rc=$?
rm -rf "$PROJ"
if [ ! -s "$OUT" ]; then echo "NO_OUTPUT $BIN rc=$rc" >&2; exit 3; fi
rm -f "$OUT.log"
echo "OK $BIN $(wc -l < "$OUT")"
