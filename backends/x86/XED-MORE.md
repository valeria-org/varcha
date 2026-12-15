# Independent x86 inventory beyond APX

[tools/check_xed_more.py](../../tools/check_xed_more.py) reads pinned text fixtures offline. It imports the installed Varcha Python package and the standard library. The checker never runs a fixture command, executes a sample instruction or synthesizes instructions from XED definitions.

Use the [Intel XED source archive](https://github.com/intelxed/xed/archive/65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip) and, optionally, the [LLVM X86 MC test directory](https://github.com/llvm/llvm-project/tree/a8d64261bc4d45209be621bd01a4349aa99e50dd/llvm/test/MC/X86). Keep the `ACEV1` subdirectory of the latter. Run from the Varcha root with a matching installed package and native library.

```text
python -I -B tools/check_xed_more.py /data/xed-65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip --llvm /data/llvm-project/llvm/test/MC/X86 --rows comparisons.tsv
```

Omit `--llvm` to inspect XED alone. `--rows` writes an optional per-example TSV. `--all-groups` and `--isa-sets` expand the declaration inventory. The checker verifies SHA-256 fingerprints of the sorted relative names and file contents, separated by NULs with CRLF normalized to LF. It fails on unrecognized gaps, changed reference files and unexpected results for accepted forms. The four known strict-invalid hints remain visible. `--require-all` also fails on those rows. No build relies on these corpora.

## What the counts mean

The XED archive has **6,939 declaration blocks, 8,810 PATTERN lines and 1,991 distinct ICLASS labels** outside `datafiles/apx-f`. The 395 text files contain 124 files with declarations under 88 groups, 108 distinct EXTENSION labels and 241 explicit ISA_SET labels. There are 1,036 blocks without an explicit ISA_SET.

A group is a top-level name under [datafiles](https://github.com/intelxed/xed/tree/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles). This census counts declarations as written, including replacement NOP definitions. It leaves out XED's build-time deletion, alias and form-expansion logic. Multiple PATTERN lines can belong to one block and one class can span many forms. The archive's separate APX source and command streams have their own [comparison](APX-CENSUS.md).

| Selected XED group | Distinct classes | PATTERN lines | Evidence in the positive examples |
| --- | ---: | ---: | --- |
| avx10-2 | 96 | 575 | LLVM assembly and disassembly, plus two extra register encodings |
| avx10-2-aux | 21 | 114 | LLVM examples for every class, one XED decoder case |
| avx10-3 | 36 | 216 | GNU fixtures and twelve low-half interleave encodings |
| avx10-bfly | 1 | 6 | 30 GNU fixtures |
| avx10-bmm | 3 | 14 | LLVM uses VBITREVB for XED's VBITREV spelling |
| ace-1 | 16 | 25 | LLVM examples for every class and one XED BSRMOVF |
| ace-2 | 11 | 13 | Two XED TOP1PD cases |
| movrs | 6 | 15 | Scalar MOVRS, VMOVRS and PREFETCHRST2 |
| sm4-evex | 2 | 12 | VSM4KEY4 and VSM4RNDS4 |
| ibhf | 2 | 3 | IBHF plus two fallback NOP patterns |

The [AVX10 census](AVX-CENSUS.md) checks 925 individual patterns across five of these folders. A class match alone does not establish coverage of every width, prefix or operand variant.

## XED positive examples

There are 712 command directories outside `tests-apx`, including nine under `datafiles/avx512f/tests` and one under `datafiles/mpx/tests`. The checker omits 58 nonzero return codes and two positive API checks with no encoding. The remaining **652** cases cover 471 distinct mode/input pairs. Repeated inputs can deliberately select different semantics. They include 21 in 16-bit mode, 366 in 32-bit mode and 265 in 64-bit mode.

The main comparison passes **648/652**. All four strict-invalid hints pass a second check under the public structural default. All 652 examples have an explicit outcome.

| Suite and example | Bytes | Main result |
| --- | --- | --- |
| tests-amx 15 | `62b68c409584f500000010` | BSRMOVF with two ZMM-sized inputs |
| tests-amx 16, 18 | `62f2e74848ca`, `6292e74848ce` | TOP1PD with paired ZMM source |
| tests-avx512 31 | `62f57c0837443701` | VCVTBF42HF8 with an eight-byte memory source |
| tests-base 305–307, 557 | `0f1aff`, `0f1bff`, `f30f1bff`, `f3410f1efc` | Strict invalid, default available reserved NOP with matching length and exact replay |

The checker reads bytes from the reference output, using the decoded first length where supplied. For `-de` an identical re-encoding gives the consumed prefix of the input, while XED's discrepancy diagnostic supplies the original decode length. Some inputs include trailing bytes. The four [ILD](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/examples/xed-dec-ild.c) checks use its long-mode default and cover length and replay only. Other cases compare length, replay, availability and normalized class names. Prefix-bearing ICLASS labels also check LOCK and REP spelling. The XED comparison does not infer operand order or widths from request strings.

Varcha starts from strict x86. MPX is enabled for its sample. The CET-off, CLDEMOTE-off and Haswell PREFETCHI examples select reserved NOPs. IBHF-off clears its own feature and uses structural mode. Legacy BSF selections clear BMI1. [XED chip modes](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/src/common/xed-chip-modes.c#L48-L59) distinguish Pentium's MODEP5 and first-prefix selection from Pentium Pro and Quark. Only the exact PENTIUM requests select `p5-rep`, including [LOOPcc](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/xed-isa.txt#L8568-L8610) and repeated CMPSD prefixes. These targeted choices do not emulate every named chip.

## LLVM comparison

At revision `a8d64261bc4d45209be621bd01a4349aa99e50dd`, 28 files give **5,226 distinct mode/input pairs**. There are 2,536 cases in 32-bit mode and 2,690 in 64-bit mode. Each accepted example must match length, availability, mnemonic, exact replay, canonical encoding and the entire printed operand list. The checker uses the supplied Intel syntax except for the AT&T-only 64-bit NI file. Normalization removes spacing and the explicit assembler encoding selector, converts hex to decimal and normalizes scale multiplication order. Masks, zeroing, rounding, sizes, operands and displacements stay in the comparison. The checker accepts the LLVM spelling VBITREVB for the current [VBITREV](AVX10-MATRIX.md) on 19 inputs. The TSV retains both names.

| LLVM group | Cases | Passed | Unsupported | Strict invalid |
| --- | ---: | ---: | ---: | ---: |
| AVX10.2 BF16 | 1,506 | 1,506 | 0 | 0 |
| AVX10.2 COMX | 96 | 96 | 0 | 0 |
| AVX10.2 COPY | 44 | 44 | 0 | 0 |
| AVX10.2 CONVERT | 740 | 740 | 0 | 0 |
| AVX10.2 MINMAX | 276 | 276 | 0 | 0 |
| AVX10.2 SATCVT | 648 | 648 | 0 | 0 |
| AVX10.2 NI | 756 | 756 | 0 | 0 |
| AVX10.2 SATCVTDS | 520 | 520 | 0 | 0 |
| AVX10.2 AUX | 392 | 392 | 0 | 0 |
| BMM | 38 | 38 | 0 | 0 |
| IBHF | 1 | 1 | 0 | 0 |
| MOVRS | 48 | 48 | 0 | 0 |
| VMOVRS | 24 | 24 | 0 | 0 |
| PREFETCHRST2 | 12 | 12 | 0 | 0 |
| SM4 EVEX | 84 | 84 | 0 | 0 |
| ACEV1 | 41 | 41 | 0 | 0 |
| **Total** | **5,226** | **5,226** | **0** | **0** |

The NI file includes 80 VEX encodings. The 44 COPY assembly rows select existing transfers. The [separate disassembly comparison](AVX-CENSUS.md) covers the eight new zero-extending patterns. Five ACEV1 examples use shared AMX controls.

A second pass performs **14,915 feature comparisons**. It checks 4,462 version 2 encodings without each required version bit and with the independent version 1 auxiliary bit alone. Of these, 1,316 remain available through the independent bit. Another 392 auxiliary forms each have two positive paths and a negative check. BMM has 38 examples checked without either required bit. The other 277 checks remove AVX10, SM4, MOVRS or IBHF. Disabled IBHF and PREFETCHRST2 fall back to an available reserved NOP under the structural default and fail in strict mode. These controls check the decoder contract. Hardware execution and operating system state are outside the comparison.

**Rustbox, 15 December 2026.** The LLVM comparison had not run on rustbox, because the LLVM MC test trees at `a8d64261` were not on the host. With the user's approval `llvm/test/MC/X86` was fetched at that revision. The checker ran at `fa653b9` with `--llvm` and `--rows` (Linux 7.0.0 x86-64, Python 3.14.4, the tree's `bindings/python` with a `libvarcha.so` from the same tree, `python -I`). The XED ZIP was the one the [XED inventory](XED-INVENTORY.md#linux-run-on-rustbox) uses. `ISA_SHA`, `TEST_SHA` and `LLVM_SHA` matched. The checker reproduced the declaration table, the XED result of 648 of 652 with the four strict-invalid hints passing the structural check, the LLVM table of 5,226 of 5,226 in all 16 groups and the 14,915 feature comparisons. Nothing changed. Without `--llvm` the XED part gave the same output as on the frozen tree.
