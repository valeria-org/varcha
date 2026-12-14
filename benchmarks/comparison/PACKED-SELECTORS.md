# AMD64 packed selector regression checks

The [optional comparison](packed_selectors.rs) checks the direct read and delayed compact projection of the same input against a frozen decoder. The baseline must support [AVX10.1 convergence](../../backends/x86/CPUID-VECTOR.md), matching feature bits and current prefix behavior. Use a separate snapshot from before the selector change. Only `crates/core/src` and `backends/x86/src` are required in that snapshot.

From the Varcha root, set `$base` to that snapshot and `$fixtures` to the iced Intel test folder at revision `eb021de2c929`. The two commands use the [standard comparison](COMPACT.md) and add this gate. They require Python and rustc. No timing or execution of fixture bytes is involved.

```powershell
$fixtures = "../iced/src/UnitTests/Intel"
python -B benchmarks/comparison/compare_revision.py $base $fixtures --packed-selectors
python -B benchmarks/comparison/compare_revision.py $base $fixtures --packed-selectors --all-features
```

The option enables the AVX10 profile comparison and caller-provided operand check. It requires the compact API. The broader `--wide --vector-matrix --compare-avx10` passes can run in the same invocation.

## What is checked

* The ten 0F 38 broadcast opcodes cross the two VEX lengths, all four EVEX length fields, all pp and W values, selected register extensions, legal and reserved source values, and mask, zeroing and EVEX.b controls.
* Fifteen 0F opcodes cover supplemental transfers, group subopcodes, mandatory prefixes, trailing immediates and VZERO forms. VADDPS and VSHUFPS additionally sweep all 256 EVEX P2 bytes. Five ModRM and SIB samples per prefix and opcode include register, signed disp8, RIP-relative, disp32 and base-less forms.
* Every complete buffer runs on eight profiles in default and strict mode. The profiles are generic, no optional features, AVX, AVX2, AVX-512F, F+VL, F+VL+BW+DQ and AVX10 alone. Every synthetic buffer also rotates through one of those 16 settings for both finalities of every cut. The 17 anchors repeat that last check under all 16 settings.
* [Site::check_profile](compare_revision.rs) compares exact spans, error priority, state, full instructions with effects and operands, summaries, direct fields, compact getters, delayed expansion and reused operand buffers. Successful compact reads must replay on the exact byte span with either finality.

The gate requires **45,977 buffers** and **2,255,944 comparisons**, including 1,127,972 strict. For the matched snapshot, 145,116 reads succeeded, including 78,847 nominal unavailable records. The remaining reads returned 281,857 requests for more bytes, 281,857 truncations, 539,994 invalid, 993,060 unsupported and 14,060 operand errors. Prefix adjustment count was zero. These are comparison counts with repeated input cuts and profiles. The matrix checks behavior preservation and does not infer a decoder's internal path or establish that every reserved encoding is classified correctly.

## Independent inputs

LLVM MC 21.1.0 produced the 17 encodings below in source order. The verifier checks the archive against explicit expectations for operand and register order, displacement scaling, byte offsets and widths, masks, rounding, mnemonic, exact span and profile availability. The feature expectations exercise Varcha's profile rules, including AVX2 for register-source VEX broadcasts and the AVX10 alternative on the selected EVEX forms. LLVM provides the encodings only. Reproduce them with this optional PowerShell command.

```powershell
@'
vbroadcastss ymm9, dword ptr [r10+r11*4-128]
vbroadcastss ymm9, xmm12
vbroadcastsd ymm9, xmm12
vbroadcastsd ymm9, qword ptr [rip+16]
vbroadcastf32x2 zmm17{k5}{z}, xmm29
vbroadcastf32x2 zmm17{k5}{z}, qword ptr [r10+r11*4-1024]
vbroadcasti64x2 zmm17{k5}{z}, xmmword ptr [r10+r11*4-2048]
vpbroadcastb ymm21{k6}, byte ptr [r10+r11*4+127]
vpinsrw xmm11, xmm7, r9d, 0x80
vpslldq ymm12, ymm9, 0x81
vmovq xmm10, r11
movq r11, xmm10
vaddps zmm17{k3}{z}, zmm20, zmm31, {rd-sae}
vaddps zmm17{k3}{z}, zmm20, dword ptr [r10+r11*4-512]{1to16}
vshufps zmm18{k6}{z}, zmm20, zmm31, 0x81
vzeroupper
vzeroall
'@ | llvm-mc -triple x86_64 --x86-asm-syntax=intel -show-encoding
```
