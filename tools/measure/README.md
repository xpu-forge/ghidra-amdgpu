# Operand-level accuracy measurement

This harness answers one question: **of the instructions in the test corpus,
what share does this grammar render exactly as the vendor disassembler does?**

"It decodes" and "UNKNOWN is low" do not answer that question. A grammar can
decode every byte, report zero unknowns, and still name the wrong register in
every vector instruction — which is what this one did before the audit.

## Oracle

`llvm-objdump` from LLVM 18 with the AMDGCN target, run in a container so the
version is pinned:

```
docker build -t amdrev-llvm:18 - <<'DOCKER'
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends llvm-18
DOCKER
```

Check the target is present before trusting anything:

```
docker run --rm amdrev-llvm:18 llvm-objdump-18 --version | grep amdgcn
```

`llvm-objdump` picks the subtarget from the ELF `e_flags`, so no `--mcpu` is
needed, and it prints the raw encoding after each instruction as
`// ADDR: WORD WORD` — that is the byte-level key the two decodes are joined on.

**GFX7 cannot be measured.** LLVM has no disassembler for pre-GCN3 subtargets
(`llvm-objdump --mcpu=gfx700` fails with "Disassembly not yet supported for
subtarget" on every LLVM version tested, 14 through 18). The gfx700 SLEIGH
variant is therefore unmeasured, not measured-and-passing.

## Method

Both sides are **linear sweeps** over every executable byte: decode at the
cursor, record, advance by the decoded length. Ghidra's own disassembler
follows control flow, which conflates "the grammar is wrong" with "the
disassembler never reached this block"; the sweep isolates the first, which is
what a grammar is responsible for. `DumpLinear.java` does this with
`PseudoDisassembler`.

The two sequences are joined on address after recovering Ghidra's constant
image-base shift, and every pair is then re-checked on raw bytes. A pair whose
bytes differ means the grammar gave the instruction a different **length**;
that is reported in its own class rather than being counted as an operand
error, because it desynchronises everything after it.

Corpus entries are keyed by **content hash**, not basename: the corpus has
several distinct binaries sharing a name across `test/hip/` and
`test/code_objects/`.

## Normalisation

Only two pure rendering conventions are normalised away, and both are
recoverable from information already on the line:

* the `_e32` / `_e64` encoding-size suffix llvm appends to VALU mnemonics — it
  restates the instruction length, which is printed anyway. `_dpp` and `_sdwa`
  are **not** stripped: they announce operand modifiers.
* branch displacements — llvm prints the raw signed word count from the
  encoding, Ghidra resolves it to an address. Both name the same instruction.

Register widths, inline constants, address-space modifiers, waitcnt fields and
operand order are compared literally. Nothing that names a different register,
constant or memory location is normalised.

## Running it

`$AMDREV_WORK` must NOT contain a path element starting with a dot.  The
headless analyzer builds its project directory under it and Ghidra 12.1.3
rejects such a path outright -- "Path element starting with '.' is not
permitted" -- so every decode fails with no output and the aggregate reports
0 objects compared.

```bash
export AMDGPU_REPO=$PWD
export AMDREV_WORK=$HOME/amdrev-measure       # NOT a dotted path: see above
export AMDGPU_GHIDRA=$HOME/ghidra-amd        # a copy that is YOURS
mkdir -p "$AMDREV_WORK"

# arch detection for the corpus (one line per file: "<path> EF_AMDGPU_MACH_...")
docker run --rm -v "$PWD:/w:ro" amdrev-llvm:18 bash -c \
  'cd /w; find test -name "*.co" -o -name "*.hsaco" | sort | while read -r f; do
     m=$(llvm-readobj-18 --file-headers "$f" 2>/dev/null |
         grep -oE "EF_AMDGPU_MACH_AMDGCN_GFX[0-9A-Za-z]+" | head -1)
     echo "$f ${m:-NONE}"; done' > "$AMDREV_WORK/arch.txt"

python3 tools/measure/corpus.py              # enumerate + dedupe by content hash
python3 tools/measure/cache_truth.py         # cache the oracle decode

for s in data/languages/amdgpu_gfx*.slaspec; do
  "$GHIDRA_SLEIGH" -e "$s"                   # or sleigh -l -e to check conflicts
done
./tools/measure/install_grammar.sh
./tools/measure/run_ghidra.sh after
python3 tools/measure/aggregate.py after
python3 tools/measure/before_after.py before after   # same-object comparison
```

`AMDGPU_GHIDRA` must be a Ghidra install that is **yours**, not a shared one.
There is deliberately no `${GHIDRA_HOME:-...}` fallback anywhere in this
harness: such a default silently redirects to a system install and produces a
convincing but false "my change had no effect" result.

`sleigh -l` reports pattern conflicts; plain `sleigh` accepts them silently and
picks a winner arbitrarily. Every spec must end at exit 0 with zero
"cannot be distinguished" messages.
