# Armv8.1-M predication, registers and memory

The [MVE module](src/mve.rs) covers 846 form codes. Each code distinguishes the operand layout and element type. A comparison's condition and group mask are operands. The available [LLVM checks](tests/mve_inventory.rs) compare normalized disassembly in little-endian order and assemble the resulting spelling for both byte orders. Checked construction and exact encoding are tested on both.

| Family | Forms | Evidence |
|---|---:|---|
| VCMP and VPT | 44 | 6,624 permitted comparisons with a Q or scalar input, each standalone and starting a group |
| VPST, VPNOT, VCTP | 6 | All 15 VPST masks, the zero-mask VPNOT and 56 VCTP assignments |
| Three Q registers | 109 | All 55,808 register assignments across integer and floating-point arithmetic, logical, shift, minimum, maximum, VPSEL and related instructions |
| Multiply long, high and dual | 56 | All 512 Q triples per form |
| Arithmetic with a scalar register | 74 | All 1,024 assignments per form |
| In-place shifts by a scalar register | 24 | All 128 assignments per form |
| Core-register selects | 4 | 176,400 register and condition assignments including ZR |
| Short and long scalar shifts | 17 | 16,364 permitted immediate and register shifts |
| Complex arithmetic, carry and VSHLC | 17 | 11,520 integer and 9,152 floating-point assignments |
| [Two Q registers and immediates](MVE_UNARY.md) | 220 | 148,904 permitted assignments, including modified constants |
| [Reductions, lane transfers and sequences](MVE_REDUCE.md) | 133 | 144,208 permitted assignments including 11 forms shared with VFP |
| MVE memory | 142 | 45,504 scalar-base immediates, 23,160 indexed cases, 5,760 vector-base immediates and 5,916 interleaved lists |

The three rows covering products, scalar arithmetic and in-place shifts share a 107,520-case test. LLVM independently matched the 96,720 permitted cases. A separate 10,800 constrained assignments preserve the input with `available = false`. See the [long-result restrictions](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1268) and [saturating multiply](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1327) in Arm DDI0553B.v. When the result spans two beats, the first write could overwrite a later input. The counts also include prohibited SP and PC operands.

## Complex arithmetic and carry

[VCADD](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1051) and VHCADD take a rotation of 90 or 270 degrees. [VCMLA](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1059) and VCMUL also accept 0 and 180. The last operand stores the rotation in degrees. The [checks](tests/mve_inventory.rs) distinguish 1,344 constrained overlaps from the permitted assignments. Checked encoding rejects those overlaps.

[VADC](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1030) and [VSBC](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1385) read carry from FPSCR.C. Advancing the carry clears FPSCR.N, Z and V. In a predicated slot the result may retain all four flags. VADCI and VSBCI initialize them even if the first beat is inactive. [VSHLC](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1395) instead reads and writes a core register and takes a shift from 1 to 32. [Tests](tests/mve.rs) keep these effects separate from the core flags.

## Selecting features

Use `THUMB.with_options(M_PROFILE | MVE)` or the `t32-mve` preset for integer MVE. Floating-point MVE is separate from scalar floating point. Enable `M_FP` or `M_FP64` plus `FP16`, and set `mve::FLOAT` in `extensions_hi`. Its profile key is `mve-fp`. Unsupported vector floating-point forms retain their fields and replay on integer MVE. Checked construction and encoding require the extension. See Arm's [Helium configuration choices](https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/armv8_2d00_m-based-processor-software-development-hints-and-tips).

## Core registers

`M_PROFILE` with `mve::MAIN` in `extensions_hi` enables Armv8.1-M Mainline. The profile key is `v8.1m`. MVE implies this generation. The four selects take Rd, Rn, Rm and a `Condition32` as an immediate. Either source may be ZR. CINC, CINV, CNEG, CSET and CSETM use inverted conditions when printed. Scalar shifts require MVE and may be conditional inside IT. The long destination uses an even low register and an odd high register. A saturating core instruction may set APSR.Q. It does not update the vector QC bit.

The [CSEL diagram](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=613) allows LO with ZR as the first source. LLVM MC 21.1.0 disassembles 210 of these as RRXS with a warning. The test checks the exact discrepancy and reassembles the CSEL spelling in both byte orders. See also the [long shift restrictions](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=724) and [saturating examples](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=994).

## Vector memory

Each operation takes one, two or four Q registers in order followed by a memory operand. The code selects writeback, post-indexing and interleave pattern. `Memory.width` is the maximum transferred payload in bits, before predication. For example, `vldrb.u32` transfers 32 bits and expands each byte into a 32-bit lane. The [load diagrams](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1168) and [store diagrams](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1422) specify the actual addressing constraints.

- Scalar bases use core register numbers. Extending loads and narrowing stores with immediate offsets use R0 to R7 only. Displacements are signed bytes and must be multiples of the memory element size. A decoded negative zero re-encodes with the original sign. A newly assembled zero displacement uses the positive sign. LLVM MC prints post-index `#-0` but rejects it as input, so the assembly comparison for those cases uses `#0`.
- [Gather and scatter](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1173) use a Q base and immediate displacement or a core base and Q index. The index scale is 1 or the memory element size in bytes. A gather destination cannot be the vector holding addresses. Predicated loads zero inactive lanes. Address writeback remains unconditional.
- [Two-register](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1154) and [four-register](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1156) interleaving transfers access 128 bits in total per instruction. Each load preserves part of every listed register. A complete sequence needs every pattern. Writeback increments the base by 32 or 64 bytes. These instructions cannot occupy a VPT slot.

## Predicate state

Pass the incoming `State` to `decode` or `Op::assemble`. Its `b` field contains an active mask and Then or Else state. The returned state applies to the next instruction. A compare such as `vpteee.i8 eq, q0, q1` starts four slots. Their incoming `b` values are 9, 18, 20 and 24. The final state is zero. Keep the entire sequence in one block for movement. [Group tests](../../crates/disasm/tests/groups.rs) check that partial and reordered sequences cannot move.

- `VCMP` takes a `Condition32` value as an immediate, Qn and either Qm or Rm. `VPT` adds a final immediate mask in 1 through 15. Use `Condition32::Hs` for the unsigned CS spelling. Use `Reg(mve::ZR)` for scalar ZR. Q0 through Q7 have IDs 160 through 167. Integer comparisons using SP are constrained. The floating selector space with the same register number has separate assignments.
- `VPST` takes the mask and uses the existing predicate. The word with all mask bits clear is `VPNOT`. Its form ID is distinct from the original VPST ID. A group cannot start inside IT or VPT. [Arm's VPT rules](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=190) describe the architectural state. LLVM MC 21 rejects `vpnott` in a VPST block. [Arm explicitly permits predicated VPNOT](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1294), and the [regression test](tests/mve.rs) preserves this distinction.
- `mve::info` records physical Q and core register masks, P0 reads and writes, the two predicate states, potential cumulative saturation and constrained assignments. A nonfinal slot that inverts P0 at a Then/Else transition also reports a P0 write. [Predicate metadata](PREDICATION.md) separates this inversion from explicit writes. Merging writes read the destination for retained lanes. Dual product forms retain alternating lanes even without an explicit predicate. The masks cover the decoded state. They do not model implicit tail predication, interrupted beat state, floating-point traps or the concrete lane values.
- `mve::forms()` enumerates identities. `Op::example` returns an editable instruction. `Op::assemble` accepts operands in the original order regardless of aliases, including both source registers for VORR printed as VMOV.

## LLVM fixture comparison

Run `python tools/check_mve.py path/to/llvm/test/MC/ARM --tsv mve.tsv` from the workspace with the installed wheel and LLVM MC 21.1.0. The checker reads the 19 `mve-*.s` files from [llvmorg-21.1.0](https://github.com/llvm/llvm-project/tree/llvmorg-21.1.0/llvm/test/MC/ARM) and verifies their combined digest. The 1,912 literal encoding comments yield 1,138 distinct four-byte inputs. LLVM accepts 983 on the integer configuration and 1,138 with MVE FP and FP64. For both configurations the checker compares each accepted instruction at address zero, including exact encoding, spelling and typed reconstruction where a catalog applies. It normalizes whitespace, case, binary32 literals and Thumb loop targets relative to PC + 4. The sets overlap and include some scalar instructions. The checker excludes symbolic fixups and negative diagnostics.

This catalog does not establish full M-profile or MVE coverage. See [low-overhead loops and Branch Future](LOOPS.md) for tail control and the adjacent VCTP encoding checks. See also [status and context transfers](MSTATE.md) and [scalar VFP](README.md).
