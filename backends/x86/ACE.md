# AI Compute Extensions

## ACE v1 and shared operations

The 64-bit backend recognizes all 25 encoding patterns in [Intel XED's ACE v1 table](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/ace-1/ace-1-isa.xed.txt). It also covers 12 [AMX-AVX512 row transfer and conversion patterns](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/amx-dmr/amx-dmr-isa.xed.txt) and reuses four existing AMX controls. See [ACE v1 revision 1.16.3.1](https://x86ecosystem.org/wp-content/uploads/2026/07/ACE_v1_Specification_public.pdf), §§3, 5.7–5.8, 6.3, 12–15 and Appendix C.

| Family | Required instruction feature |
|---|---|
| BSRINIT, BSRMOVF/H/L, tile row and column writes, TOP2 and TOP4 outer products | `ACE1` |
| TILEMOVROW to ZMM and TCVTROW* | `ACE1` or `AMX_AVX512` |
| LDTILECFG, STTILECFG, TILERELEASE, TILEZERO | `ACE1` or `AMX_TILE` |

`ACE1` and `AMX_AVX512` occupy bits 62 and 63 of `Profile::extensions_1`. Both are enabled by default. Extended general-purpose index registers and addresses require APX. The gates describe the individual instruction. Runtime support for the complete ACE package also depends on the processor version, AVX10 prerequisites, enabled OS state, tile palette and configured dimensions.

Use `ace_op` to identify a form and `AceOp::build(profile, operands)` to construct it in Intel order. The shared controls use `AmxOp`. A register or an immediate selects the row or column encoding. The destination bank selects the TILEMOVROW direction. Tile writes preserve the rest of the tile and outer products accumulate, so both read and write destination operand zero.

`Register::BSR0` is register 389 with width 1024 bits. BSRMOVF writes both halves. BSRMOVH and BSRMOVL address a single 512-bit half. `bsr_access` distinguishes those effects, implicit initialization, and two interleaved scale groups read by a TOP4MX operation. The upper half uses imm8 bits 1–0 and the lower half uses bits 4–3. The encoder retains all eight immediate bits. Memory operands use 64-byte compressed displacements.

## ACE v2 and independent floating-point operations

The [ACE v2 specification](https://x86ecosystem.org/wp-content/uploads/2026/11/ACE_v2_AVX10_3_Specification_public.pdf), §§2.2, 8–10, and [Intel XED](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/ace-2/ace-2-isa.xed.txt) assign 13 encoding patterns to 11 additional operations. All require `ACE1` plus the bit returned by `AceOp::extensions_2()` in `Profile::extensions_2`.

| Bit | Feature | Operations |
|---|---|---|
| 0 | `ACE_2` | TOP4MXBSUPS, TOP4MXBUSPS, TOP4MXBUUPS and the five TOP8FMX FP4/INT4 operations |
| 1 | `ACE_OP_FP16` | TOP2PHPS |
| 2 | `ACE_OP_FP32` | TOP1PS |
| 3 | `ACE_OP_FP64` | TOP1PD |

The three floating-point gates are individually enumerated. TOP4MXBSSPS remains a v1 operation. All 13 patterns have a read-write tile destination and two ZMM source operands. TOP1PD requires an even first source register. `ace_source_pair` returns the explicit base and the implicit next register. Strict decoding and construction reject odd bases. Structural decoding preserves the offending register and marks the record unavailable.

TOP1PS and TOP1PD support four embedded rounding modes. Pass `Some(Rounding::Nearest)`, `Down`, `Up` or `TowardZero` to `AceOp::build_with_rounding`. Embedded rounding implies SAE. `ace_mxcsr` reports possible MXCSR status updates separately from EFLAGS. With rounding specified, FTZ and DAZ remain inputs and there are no status updates.

`ace_scale` reports both selected groups, the scale format and any set reserved bits. The TOP8FMX forms select E5M3 with bit 6 and E8M0 otherwise. TOP4MX uses E8M0 throughout. The specification reserves other bits for software to clear. The byte-oriented decoder and builder follow XED's raw imm8 and preserve them, including the GNU fixtures' 0x7b. Use `AceOp::scale_operand` to select an allowed format and produce a canonical immediate with reserved bits clear.

## Independent checks

[tests/ace.rs](tests/ace.rs) checks strict and structural decoding, incomplete input, instruction gates, APX, editing, effects, all 256 immediate values for one outer product and both output syntaxes. Two optional checks read expected bytes and Intel text from [41 LLVM rows](https://github.com/llvm/llvm-project/blob/a8d64261bc4d45209be621bd01a4349aa99e50dd/llvm/test/MC/X86/ACEV1/acev1-intel.s) and [41 GNU assembler rows](https://gnu.googlesource.com/binutils-gdb/+/3e4ea664e87c9f406f22a4d8919274bcb5fe0d74/gas/testsuite/gas/i386/x86-64-ace_v1-intel.d). They reconstruct and encode the instructions and never execute them. On 15 December 2026 both passed on rustbox at `fa653b9`, with the LLVM tree at `a8d64261` now on that host, as did the optional GNU check of tests/ace2.rs below.

[tests/ace2.rs](tests/ace2.rs) checks all 32 first-source register numbers for TOP1PD, four rounding modes, all 2,048 raw immediates of the eight v2 scale operations and the profile combinations. Its optional check reads [eight GNU v2 rows](https://gnu.googlesource.com/binutils-gdb/+/3e4ea664e87c9f406f22a4d8919274bcb5fe0d74/gas/testsuite/gas/i386/x86-64-ace_v2-intel.d) and [five optional FP rows](https://gnu.googlesource.com/binutils-gdb/+/3e4ea664e87c9f406f22a4d8919274bcb5fe0d74/gas/testsuite/gas/i386/x86-64-ace_op_fp-intel.d).

```sh
VARCHA_LLVM_X86=/data/llvm-project/llvm/test/MC/X86 \
VARCHA_BINUTILS_I386=/data/binutils-gdb/gas/testsuite/gas/i386 \
cargo test -p varcha-x86 --all-features --test ace --test ace2 -- --include-ignored
```
