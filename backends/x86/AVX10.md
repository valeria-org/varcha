# AVX10 decoding and assembly

Generic x86 presets recognize the covered instructions by default. `avx10_version(&instruction)` reports the earliest version on the versioned feature path for the new families in this guide. It does not report the version of the machine running the library. It returns `None` for earlier AVX, AVX-512 and APX encodings that reuse a mnemonic.

Use `VectorForm::all()` to discover concrete encodings and `VectorForm::of(&instruction)` to retain the selected form. `VectorForm::build` accepts typed operands and EVEX options. The [native](../../bindings/README.md#x86-vector-and-tile-construction) and [Python](../../bindings/python/README.md#avx10-and-ace-forms) interfaces expose the same 504 selectors, including [ACE](ACE.md). The [pattern census](AVX-CENSUS.md) checks every selector and documents the differences with LLVM and XED.

## Feature selection

For a custom profile, select the advertised features in `Profile::extensions_1`. The decoder preserves known instructions with `available = false` when the selected profile lacks the required bits. Checked assembly and encoding reject those unavailable forms. Replay still returns the input bytes. Feature selections for different versions are independent, so a custom version 3 profile that also accepts version 2 forms should set both bits.

| Family | Feature path | Typed Rust interface |
|---|---|---|
| EVEX SM4 and VMOVRS | `AVX10` plus `SM4` or `MOVRS` in the primary options, VMOVRS in 64-bit mode | `Simd38`, `Vmovrs` |
| [Bit matrix multiply, bit reversal and butterfly](AVX10-MATRIX.md) | `AVX10` plus `AVX10_BMM` or `AVX10_BFLY` | `Bmm`, `vpmldsabflydq` |
| Enhanced scalar comparisons, partial copies, BF16 arithmetic and classification | `AVX10` and `AVX10_2` | `Comx`, `MovZxc`, `Bf16` |
| Saturating conversions, extrema, VMPSADBW and VDPPHPS | `AVX10` and `AVX10_2` | `AvxConvert`, `SatCvtDs`, `Simd3a`, `Simd38` |
| FP8 and FP16 conversions, EVEX VNNI integer dot products | `AVX10` and `AVX10_2`, or `AVX10_1_AUX` alone | `AvxConvert`, `Simd38` |
| [Auxiliary packing, conversion and byte operations](AVX10-AUX.md) | `AVX10` and `AVX10_3`, or `AVX10_2_AUX` alone | `Avx10Aux` |
| [BF16, INT4 and FP4 conversions and interleaving](AVX10-3.md) | `AVX10` and `AVX10_3` | `AvxConvert`, `Int4Convert`, `AvxInterleave` |

The [version 2 CPUID declarations](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx10-2/cpuid.xed.txt) assign auxiliary bit 2 in CPUID.24H.1.ECX to the conversion and integer subset. The [version 3 declarations](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx10-3/cpuid.xed.txt) include an alternative to [auxiliary bit 3](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx10-2-aux/cpuid.xed.txt). A generic profile enables both versioned paths. When testing absence, clear every path to the individual operation. APX addresses have their own gate.

## What changes with the encoding

* The [enhanced EFLAGS comparisons](https://docs.alexrp.com/x86/x86_intel_avx_10_2.pdf#page=149) write CF, PF, ZF, SF and OF, and clear AF. Conventional COMIS instructions write CF, PF and ZF, and clear OF, SF and AF. Effects describe successful completion. The operands are read in both cases.
* The [zero-extending partial copies](https://docs.alexrp.com/x86/x86_intel_avx_10_2.pdf#page=240) operate on XMM registers or a single 16- or 32-bit memory element. Both load and store encodings permit two XMM registers. `MovZxc::of` retains the encoded direction. A dword copy scales a compressed displacement by four and a word copy scales it by two. The existing GPR transfer encodings use different prefix groups.
* Use the encoded vector length with the conversion builders. Register widths reflect physical XMM, YMM or ZMM operands. The source and destination can have different lengths. Masked merging reads an old register destination, while a zeroing mask removes that read unless the instruction also accumulates.
* Use `from_code` to keep a selected form when editing operand values. A typed rebuild can also use `evex_options` when the replacement operands support the same decorators.

## Independent checks

The [LLVM and XED comparison](XED-MORE.md) keeps the reference data out of the product. [Version 2 tests](tests/avx10_v2.rs) reconstruct 2,436 EVEX rows from five LLVM groups with typed constructors, `from_code` and `exact`. The 80 VEX controls in the NI files and 44 copy assembly examples use older encodings. The eight new copy patterns have separate register and memory checks in both 32- and 64-bit modes. [BF16](tests/bf16.rs), [SATCVTDS](tests/satcvtds.rs), [auxiliary](tests/avx10_aux.rs) and [matrix tests](tests/avx10_matrix.rs) use their own fixture counts.

Run optional tests with `VARCHA_LLVM_X86` pointing to the pinned `llvm/test/MC/X86` directory and `VARCHA_BINUTILS_I386` pointing to the pinned `gas/testsuite/gas/i386` directory. The [reference runner](../../tools/references.py) accepts `--llvm --llvm-x86 PATH --binutils-i386 PATH`. The Windows package checker accepts `--xed ARCHIVE --llvm-x86 PATH` and runs the comparison against the installed Python wheel. No sample bytes are executed. On 15 December 2026, with the LLVM tree at `a8d64261` now on rustbox, the six `llvm_x86_files_*` and five `binutils_i386_files_*` tests that the runner adds passed there at `fa653b9`. See the [XED inventory](XED-INVENTORY.md#linux-run-on-rustbox) for that run.
