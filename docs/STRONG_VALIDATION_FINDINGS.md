# Strong-validation findings (Ghidra SLEIGH vs llvm-objdump)

`tests/test_ghidra_decode_validation.py` force-disassembles every gfx1100
corpus code object with the compiled AMDGPU SLEIGH grammar (via
`analyzeHeadless`) and diffs the base mnemonic against the llvm-objdump oracle
address-for-address. This is the strong form the weak
`test_llvm_objdump_validation.py` (CSV-family coverage) could not provide.

Run: Ghidra 12.0.4 + bundled corpus.

## Fix status

Bugs **2–7 below are FIXED** in the working tree and verified (recompiles
clean; strong test stays 23 passed / 1 xfail with no regression; spot-decodes
of the cited bytes now produce the correct mnemonic):

- **#2 `s_and_not1_b32`** and the whole gfx11 SOP2 logical-ops region
  re-derived (`s_nand`/`s_nor`/`s_xnor`/`s_cselect`/`s_bfe_u32`/`s_bfe_i32`
  opcodes corrected; `s_and_not1_b64` / `s_or_not1_b32` / `s_or_not1_b64`
  added with semantics). Verified: `916A067E` → `S_AND_NOT1_B32`.
- **#3 `flat_load_*` vs `global_load_*`** — added the `flat_seg` token field
  `(16,17)` to `amdgpu_base.sinc` and gated FLAT (`flat_seg=0`) vs GLOBAL
  (`flat_seg=2`) across the LOAD/STORE/ATOMIC families.
- **#4 `s_or_saveexec_b32`** — SOP1 op `0x21` → `0x22`. Verified:
  `BE802203` → `S_OR_SAVEEXEC_B32`.
- **#5 `ds_bpermute_b32`** — op `0x33` → `0xB3`; removed the colliding
  `_fi_` duplicate binding.
- **#6 `s_mul_hi_i32`** — restored at SOP2 op 46 (was mis-bound to
  `s_bfe_u32`), with signed-multiply-high semantics + imm32 form.
- **#7 `global_atomic_cmpswap_b32` / `_swap_b32`** — opcodes were swapped
  (`0x33`/`0x34`); corrected.

**#1 (VOPD dual-issue `v_dual_op` placeholder) REMAINS** — it is the
structural item (per-op OPX/OPY constructor expansion) and the sole reason
`rocblas_gfx1100_SS.co` stays below 95% (kept as a loud `xfail`).

## Aggregate

After whitelisting the two legitimate-alias classes (below), Ghidra agrees
with llvm-objdump on **1,008,625 / 1,010,728 = 99.79%** of shared addresses
across the 24 gfx1100 objects (post-fix; was 1,001,055 / 1,004,619 = 99.65%
before the opcode-table fixes). Per-object rates are all >=95%
except `rocblas_gfx1100_SS.co` (83.16%), which is the heaviest user of the
under-specified VOPD decode below. After fixing bugs 2-7, the *only* remaining
mismatch class corpus-wide is the VOPD `v_dual_op` placeholder (~2103 sites).

## Whitelisted (NOT bugs -- same opcode, two spellings)

| objdump          | ghidra           | why it is equivalent |
|------------------|------------------|----------------------|
| `s_subb_u32`     | `s_subc_u32`     | SOP2 opcode 5, one instruction. binutils keeps the historical GCN name `s_subb_u32`; current AMD ISA / Ghidra spell it `s_subc_u32`. Same encoding, same semantics (scalar subtract-with-carry/borrow). 2624 sites. |
| `*_e32` / `*_e64`| (suffix dropped) | llvm annotates the VALU encoding form it decoded (`_e32` = VOP1/2/C, `_e64` = VOP3). Same instruction in two encodings; Ghidra omits the suffix for the 32-bit form. Folded on both sides. |

## Real grammar bugs (NOT whitelisted -- left visible)

These are genuine mismatches: wrong mnemonic for the bytes, or a loss of the
specific opcode. They are NOT masked in the test. The single corpus they push
below the 95% gate (`rocblas_gfx1100_SS.co`) is marked `xfail(strict=True)`
so the failure stays loud rather than being whitelisted green.

### 1. VOPD dual-issue decoded to a generic placeholder (~2103 sites) -- REMAINS (structural follow-up)

| objdump              | ghidra      |
|----------------------|-------------|
| `v_dual_mov_b32`     | `v_dual_op` |
| `v_dual_fmac_f32`    | `v_dual_op` |
| `v_dual_cndmask_b32` | `v_dual_op` |
| `v_dual_mul_f32`     | `v_dual_op` |
| `v_dual_fmaak_f32`   | `v_dual_op` |
| `v_dual_add_f32`     | `v_dual_op` |
| `v_dual_sub_f32`     | `v_dual_op` |

Root cause: `data/languages/amdgpu_gfx10_vop.sinc` (~line 1150) defines a
single generic `V_DUAL_OP` constructor for the whole VOPD opcode block
(`top6=0b110010`, "Decode generically since the dual-issue pairing is
complex") instead of per-op constructors. The bytes decode, but the specific
dual op (mov / fmac / cndmask / ...) is lost. Example:
`CA100080 08060105` @ 0x24C4 -> objdump `v_dual_mov_b32 v8,0 :: v_dual_mov_b32
v7,v5`, Ghidra `v_dual_op`. Fix: expand `V_DUAL_OP` into per-`op_x`/`op_y`
constructors that emit the real OPX/OPY mnemonics.

### 2. `s_and_not1_b32` decoded as `s_nor_b32` (~589 sites) -- FIXED

`916A067E` @ 0x18B8 -> objdump `s_and_not1_b32 vcc_lo, exec_lo, s6`, Ghidra
`s_nor_b32`. Decoded SOP2 op = 34 (`(0x916A067E >> 23) & 0x7f`). The gfx10
SOP2 table in `amdgpu_gfx10_sop.sinc` maps `S_AND_NOT1_B32` to `sop2_op=20`
and `S_NOR_B32` to `sop2_op=26` -- neither is 34, so op 34 is mis-bound. The
gfx11 SOP2 opcode for `s_and_not1_b32` is 0x22 (34); the grammar's gfx11 SOP2
opcode numbers are wrong. Real bug.

### 3. `flat_load_*` decoded as `global_load_*` (~860 sites) -- FIXED (SEG-field gating added)

| objdump            | ghidra              |
|--------------------|---------------------|
| `flat_load_u8`     | `global_load_u8`    |
| `flat_load_b32`    | `global_load_b32`   |
| `flat_load_u16`    | `global_load_u16`   |
| `flat_load_b64`    | `global_load_b64`   |
| `flat_load_b128`   | `global_load_b128`  |
| `flat_store_b32`   | `global_store_b32`  |

FLAT and GLOBAL are distinct addressing forms (the SEG field in the FLAT
encoding selects flat vs global vs scratch). The grammar is not honouring the
SEG field and decodes flat-segment accesses as global. Different instruction
semantics (flat does the aperture check); real bug.

### 4. `s_or_saveexec_b32` decoded as `s_xor_saveexec_b32` (3 sites) -- FIXED

`BE802203` @ 0x274C -> objdump `s_or_saveexec_b32 s0, s3`, Ghidra
`s_xor_saveexec_b32`. Decoded SOP1 op = 0x22 (34). `amdgpu_gfx10_sop.sinc`
maps `S_OR_SAVEEXEC_B32` to `sop1_op=0x3D` and `S_XOR_SAVEEXEC_B32` to
`0x3E`; op 0x22 binds to the wrong SOP1 constructor. gfx11 SOP1 saveexec
opcodes differ from the gfx10 numbers baked into the grammar. Real bug.

### 5. `ds_bpermute_b32` decoded as `ds_bpermute_fi_b32` (5 sites) -- FIXED

The `fi` (forward-index) variant is a different DS opcode; the grammar binds
the plain `ds_bpermute_b32` encoding to the `_fi_` constructor. Real bug.

### 6. `s_mul_hi_i32` decoded as `s_bfe_u32` (2 sites) -- FIXED

Wrong SOP2 opcode binding. Real bug.

### 7. `global_atomic_cmpswap_b32` decoded as `global_atomic_swap_b32` (2 sites) -- FIXED

Compare-and-swap decoded as plain swap -- different opcode, materially
different semantics. Real bug.

## Suggested fix order

The gfx11 opcode tables (SOP1, SOP2, FLAT SEG field, VOPD) carry gfx10
numbering in several places. Re-deriving the gfx11 SOP1/SOP2 op columns and
adding the FLAT SEG discriminator + per-op VOPD constructors would lift
`rocblas_gfx1100_SS.co` past 95% and let the `xfail` be removed.
