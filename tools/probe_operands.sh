#!/bin/bash
# Ask llvm-objdump what a given encoding means, ONE ENCODING AT A TIME.
#
# Everything in tools/gen_operands.py and every opcode correction made by
# tools/check_opcodes.py was derived with this script.
#
# One invocation per encoding is deliberate. Disassembling a stream is far
# faster, but an encoding that swallows the following word (DPP, SDWA, a
# 32-bit literal) or that llvm rejects outright shifts every later result by
# one slot, and the mapping from field value to operand name silently drifts.
# That drift is invisible in the output and produces a table that is wrong in
# exactly the places that matter.
#
# Usage:  probe_operands.sh <mcpu> <file>
#         where <file> holds lines of "<value>\t0xaa,0xbb,0xcc,0xdd"
# Run it inside the pinned oracle container (see tools/measure/README.md).
m=$1; f=$2
while IFS=$'\t' read -r idx bytes; do
  r=$(echo "$bytes" | llvm-mc-18 -disassemble -arch=amdgcn -mcpu="$m" 2>/dev/null \
        | grep -vE '^\s*\.text|^\s*$' | head -1 | sed 's/^[[:space:]]*//')
  printf '%s\t%s\n' "$idx" "$r"
done < "$f"
