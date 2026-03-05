#!/bin/bash
# Linear-sweep decode of one code object with the private Ghidra install.
# $1=key  $2=sleigh variant  $3=path
set -u
GA="${AMDGPU_GHIDRA:?set AMDGPU_GHIDRA to YOUR OWN Ghidra install}"
# Deliberately not ${GHIDRA_HOME:-...}: a default silently redirects to a
# shared system install and produces a convincing but false "no effect".
SP="${AMDREV_WORK:?set AMDREV_WORK}"
KEY="$1"; VAR="$2"; SRC="$3"
OUT="$SP/$OUTDIR/$KEY.txt"
[ -s "$OUT" ] && { echo "CACHED $KEY"; exit 0; }
PROJ=$(mktemp -d "$SP/proj/p.XXXXXX")
DUMPLINEAR_OUT="$OUT" "$GA/support/analyzeHeadless" "$PROJ" p \
    -import "$SRC" -processor "AMDGPU:LE:64:$VAR" -cspec amdhsa -noanalysis \
    -scriptPath "${AMDREV_SCRIPTS:-$(dirname "$0")}" -postScript DumpLinear.java -deleteProject \
    > "$OUT.log" 2>&1
rc=$?
rm -rf "$PROJ"
if [ ! -s "$OUT" ]; then echo "NO_OUTPUT $KEY $VAR rc=$rc" >&2; exit 3; fi
rm -f "$OUT.log"
echo "OK $KEY $VAR $(wc -l < "$OUT")"
