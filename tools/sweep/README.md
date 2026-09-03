# Encoding-space sweep

The corpus harness in `tools/measure/` answers "does this grammar render the
instructions a compiler emits the way llvm-objdump does?".  It cannot answer
"is the grammar correct?", because the corpus only exercises what compilers
emit: 898,084 instructions, but only 312 distinct mnemonics against the 1,652
this grammar defines.  Four fifths of what the grammar claims to decode was
never tested by anything.

This harness answers the other question.  It drives chosen words through both
the compiled `.sla` and llvm-objdump 18 and requires them to agree in both
directions:

* the oracle decodes the word — Ghidra must render it character for character
  identically, after the same two normalisations the corpus harness uses and
  no others;
* the oracle rejects the word — Ghidra must not produce a confident decode.
  Naming an instruction for an encoding the vendor disassembler refuses is the
  defect class that made a corpus-only "100%" figure mean less than it looked.

## Oracle

llvm-objdump 18, the same pinned container image as `tools/measure/`.  It has
no raw-binary mode, so `elfwrap.py` wraps the candidate block in the smallest
ELF it will disassemble.  That is deliberate: `llvm-mc -disassemble` prints no
addresses and no lengths, so a word it gives a different length than intended
silently shifts every later line, whereas llvm-objdump's `// ADDR: WORD...`
comment pins every decode to an offset and a length.

**GFX7 is not swept.**  LLVM has no disassembler for pre-GCN3 subtargets, so
there is no oracle for it, and the `gfx700` variant stays unmeasured rather
than measured-and-passing.

llvm 18 segfaults on some SDWA encodings (gfx900 `7E9C1CF9 400E67ED`, for
one).  `sweep.py` steps over the offending word and records it as
ORACLE_CRASH, counted in neither half of the agreement figure.

## Ghidra side

`SweepDecode.java`, run under `analyzeHeadless` against a private Ghidra
install with the freshly built `.sla` installed — the same path
`tools/measure/` uses, and for the same reason: a Python model of the grammar
would measure the model, not the module.

## Layout

Each candidate occupies a 16-byte slot laid out as `[word0, word1, s_nop,
s_nop]`, and only the decode at offset 0 of a slot is compared.  The longest
instruction this grammar defines is 12 bytes, so a decode starting at slot
offset 0 or 4 ends at or before 16 and one starting at 8 or 12 is an `s_nop`:
both sides resynchronise exactly at every slot boundary, and a word the two
sides give different lengths cannot shift its neighbours.  (llvm decodes
20-byte MIMG NSA instructions on GFX10/GFX11, which do overrun; those slots
are reported as NO_ORACLE_SLOT and excluded.)

## Choosing words

`words.py`, in increasing breadth:

* `ctor` — one word per **defined constructor**, built by inverting that
  constructor's own pattern constraints, which `grammar.py` reads back out of
  the `.sinc` sources.  This is what makes "every defined mnemonic was
  exercised" checkable rather than hopeful.
* `opsweep` — for every encoding class the grammar defines, the opcode field
  swept over its whole range with the operand fields held at a legal fill.
  This reaches the opcodes the grammar does *not* define, which is where a
  confident decode of an invalid word shows up.
* `focus` — many more randomised fills for constructors the first pass left
  unverified.
* `rand` — uniform random 64-bit words.

## Running it

```bash
export AMDGPU_GHIDRA=$HOME/ghidra-mine        # a Ghidra install that is YOURS
export AMDREV_SWEEP=$HOME/amdsweep            # NOT a dotted path
for v in gfx803 gfx900 gfx90a gfx942 gfx1030 gfx1100; do
  mkdir -p "$AMDREV_SWEEP/$v"
  python3 tools/sweep/sweep.py gen   "$v" "$AMDREV_SWEEP/$v" --rand 0
  tools/sweep/run_ghidra_sweep.sh "$AMDREV_SWEEP/$v"/c000.bin "$v"
  python3 tools/sweep/sweep.py truth "$v" "$AMDREV_SWEEP/$v"
  python3 tools/sweep/sweep.py cmp   "$v" "$AMDREV_SWEEP/$v"
done
python3 tools/sweep/summary.py          # agreement, split into the two halves
python3 tools/sweep/coverage.py         # which defined mnemonics are verified
python3 tools/sweep/report.py "$AMDREV_SWEEP/gfx1100"   # grouped disagreements
```

`probe.py` decodes a hand-written list of words both ways and prints them side
by side.  Every encoding fact this pass changed in the grammar was established
with it, usually by flipping one bit at a time and reading llvm's answer
back.

`AMDGPU_GHIDRA` must be an install that is yours.  There is deliberately no
`${GHIDRA_HOME:-...}` fallback anywhere here: such a default silently
redirects to a shared system install and produces a convincing but false
"my change had no effect".
