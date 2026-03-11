#!/bin/bash
# Copy the freshly built grammar into YOUR OWN Ghidra install.
#
# $AMDGPU_GHIDRA must be a private copy (cp -a /opt/ghidra ~/my-ghidra).
# Deliberately no ${GHIDRA_HOME:-...} default: that silently redirects to a
# shared system install and yields a convincing but false "my fix had no
# effect" result.
set -e
GA="${AMDGPU_GHIDRA:?set AMDGPU_GHIDRA to YOUR OWN Ghidra install}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
EXT="$GA/Ghidra/Extensions/ghidra-amdgpu"
mkdir -p "$EXT/data/languages"
sed -e 's/@extname@/ghidra-amdgpu/' -e 's/@extversion@/local/' \
    "$REPO/Module.manifest" > "$EXT/Module.manifest"
cp "$REPO/extension.properties" "$EXT/extension.properties"
# Never copy a .sla that is still being written: compare its size twice.
cd "$REPO/data/languages"
for f in *.sla; do
  a=$(stat -c%s "$f"); sleep 1; b=$(stat -c%s "$f")
  [ "$a" = "$b" ] || { echo "still being written: $f" >&2; exit 1; }
done
rm -f "$EXT"/data/languages/*
cp *.sla *.slaspec *.sinc *.ldefs *.pspec *.cspec "$EXT/data/languages/"
# Make the .sla newer than the sources it was built from.  Otherwise Ghidra
# decides it is stale and recompiles it -- and a dozen parallel headless
# processes recompile it into the same file at once, leaving a truncated
# archive ("ZipException: invalid stored block lengths") on some of them.
touch "$EXT"/data/languages/*.sla
echo "installed $(ls "$EXT"/data/languages/*.sla | wc -l) sla files into $EXT"
