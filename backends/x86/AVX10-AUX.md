# AVX10_V2_AUX

The x86 backend handles all 21 vector classes in [ACE v1, sections 6.2 and 9](https://x86ecosystem.org/wp-content/uploads/2026/07/ACE_v1_Specification_public.pdf#page=28). They have an independent feature bit. [Intel XED's CPUID mapping](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx10-2-aux/cpuid.xed.txt) uses CPUID(24H, 1).ECX[3] for every vector length. The corresponding Varcha flag is `AVX10_2_AUX` in `Profile.extensions_1`, bit 58, enabled by the generic profile. Setting only the versioned `AVX10` and `AVX10_2` flags does not enable these classes. The [unified AVX10.3 mapping](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx10-3/cpuid.xed.txt) offers a second path with `AVX10 | AVX10_3`. `avx10_version` reports `Some(3)` for either path. APX extended addresses still need APX.

Use `Avx10Aux::of(&instruction)` to identify a form even when its feature is disabled. A disabled feature preserves structural decoding with `available = false` and fails checked construction or encoding. `Avx10Aux::named` accepts a complete mnemonic such as `vcvtbf42hf8`. `build(profile, bits, operands, options)` takes the encoded vector length, Intel operand order and `EvexOptions`. Register widths are physical register widths. Memory widths and compressed displacement multipliers follow the actual tuple.

| Operation | Operand and mask rules |
| --- | --- |
| Ten FP32 to FP8 conversions, including bias, saturation and round-to-odd | XMM destination, vector or full-length memory source, optional m32 broadcast. Only the four bias forms take a full-width register in vvvv. |
| FP8 to FP32 | XMM or quarter-length memory input. |
| FP4 to FP8 | Half-length input rounded up to XMM for registers. |
| FP8 to FP4 | Half-length register or memory output. No writemask. |
| FP6 to FP8 and FP8 to FP6 | Equal-width registers only. Writemasks are available only in the widening direction. |
| VPMOVSSDB | XMM or quarter-length memory output. A masked store cannot zero inactive elements. |
| VUNPACKB | Full-width source and byte immediate. ACE v1 section 9.9 specifies behavior even for reserved control values. All 256 bytes are preserved. |

All classes use the existing vector effects of their opcode map. A merge-masked register destination reads the prior value. A zero-masked register destination and a masked store have no such read. The mask register is exposed through `evex_options`. The operand masks include explicit sources such as VUNPACKB's control byte. They describe whole operands and do not simulate per-lane results, fault suppression, MXCSR state or floating-point arithmetic.

## Evidence

[The offline tests](tests/avx10_aux.rs) cover the 63 register and 51 memory shapes in [XED's AUX inventory](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx10-2-aux/avx10-2-aux-isa.xed.txt) in each of 16-, 32- and 64-bit modes. They include the [XED half-memory example](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/tests/tests-avx512/test-00031/stdout.reference), scaled displacement bounds, register-only restrictions, malformed fields, truncation, checked edits and RIP-relative movement.

The optional test reads both LLVM MC files under [the pinned X86 directory](https://github.com/llvm/llvm-project/tree/a8d64261bc4d45209be621bd01a4349aa99e50dd/llvm/test/MC/X86). All **392** checks pass, 196 per mode, covering all 21 mnemonics in both 32- and 64-bit modes. The test compares Intel spelling after normalizing spaces, displacement radix and index/scale order. It also checks instruction length, fields, access masks, typed reconstruction, exact reconstruction, form IDs and canonical bytes. No machine-code samples are executed. On 15 December 2026 the test passed on rustbox at `fa653b9`, reading the LLVM tree at that revision, now on that host.

```sh
cargo test -p varcha-x86 --all-features --test avx10_aux
VARCHA_LLVM_X86=/data/llvm-project/llvm/test/MC/X86 cargo test -p varcha-x86 --all-features --test avx10_aux -- --ignored
```
