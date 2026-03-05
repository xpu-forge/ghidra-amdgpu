#!/bin/bash
# Decode the whole corpus with the private Ghidra install.
#   $1 = output directory name under $AMDREV_WORK (default "out")
SP="${AMDREV_WORK:?set AMDREV_WORK}"
HERE="$(cd "$(dirname "$0")" && pwd)"
export OUTDIR="${1:-out}"
export AMDREV_SCRIPTS="$HERE"
mkdir -p "$SP/$OUTDIR" "$SP/proj"
# Output files are keyed by CONTENT HASH, not basename: the corpus holds
# distinct binaries that share a name across test/hip/ and test/code_objects/.
cut -f1-4 "$SP/work.tsv" | xargs -P "${AMDREV_JOBS:-8}" -d'\n' -I{} bash -c '
  IFS=$'"'"'\t'"'"' read -r k v g p <<< "{}"
  "$0"/ghidra_dump.sh "$k" "$v" "$p"
' "$HERE" 2>>"$SP/$OUTDIR.err"
echo "decoded: $(ls "$SP/$OUTDIR"/*.txt 2>/dev/null | wc -l) / $(wc -l < "$SP/work.tsv")"
