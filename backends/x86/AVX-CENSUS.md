# AVX10 pattern census

[`tools/check_avx_census.py`](../../tools/check_avx_census.py) joins XED instruction declarations to published examples by encoding. It checks Varcha through its Python API. It reads reference files as data, without executing the instructions, invoking the upstream test suites or generating instruction tables.

| XED folder | Patterns reached by published inputs | Published inputs | Extra literal inputs | Minimal profiles | Missing-bit checks |
| --- | ---: | ---: | ---: | ---: | ---: |
| avx10-2 | 573 / 575 | 4,478 | 2 | 732 | 1,307 |
| avx10-2-aux | 114 / 114 | 392 | 0 | 228 | 342 |
| avx10-3 | 204 / 216 | 984 | 12 | 216 | 432 |
| avx10-bmm | 14 / 14 | 36 | 0 | 14 | 28 |
| avx10-bfly | 6 / 6 | 30 | 0 | 6 | 12 |
| **Total** | **911 / 925** | **5,920** | **14** | **1,196** | **2,121** |

All 925 declarations have an example after adding the 14 explicit literals below. 923 examples are positive. The two EVEX.b literals are reserved structural records, as described below. Each row represents one XED `PATTERN` in the five selected folders. Several declarations can share a mnemonic, ISA set or Varcha form. The 5,934 positive inputs are distinct pairs of mode and bytes. Other fixture suites overlap this one and their totals should be reported separately.

## Reproduce offline

Use a Python environment with the matching Varcha package installed. Supply the following sources locally.

* [Intel XED at 65b44abb](https://github.com/intelxed/xed/archive/65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip) as the GitHub source ZIP. The checker reads 11 ISA descriptions and five CPUID files.
* [LLVM MC X86](https://github.com/llvm/llvm-project/tree/a8d64261bc4d45209be621bd01a4349aa99e50dd/llvm/test/MC/X86) and [LLVM MC Disassembler X86](https://github.com/llvm/llvm-project/tree/a8d64261bc4d45209be621bd01a4349aa99e50dd/llvm/test/MC/Disassembler/X86) at `a8d64261bc4d45209be621bd01a4349aa99e50dd`. The checker reads four assembly fixtures and 18 disassembler fixtures.
* [GNU gas i386 tests](https://gnu.googlesource.com/binutils-gdb/+/3e4ea664e87c9f406f22a4d8919274bcb5fe0d74/gas/testsuite/gas/i386/) at `3e4ea664e87c9f406f22a4d8919274bcb5fe0d74`. The checker reads eight Intel-syntax expectation files.

```sh
python -I -B tools/check_avx_census.py /refs/xed-65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip \
    --llvm /refs/llvm-project/llvm/test/MC/X86 \
    --binutils /refs/binutils-gdb/gas/testsuite/gas/i386 \
    --patterns target/avx-census.tsv
```

Use `--llvm-dis PATH` if the Disassembler directory is stored separately. The optional `--patterns` report lists each XED location, count, first example, mode and bytes. Each source group is pinned by SHA-256 over sorted relative paths and contents separated by NUL, with CRLF normalized to LF.

On rustbox (Linux 7.0.0 x86-64, 14 December 2026), the census could not run, because the LLVM MC test trees at `a8d64261` are not on that host. With the checker's own readers, the XED ZIP (made with `git archive` from `65b44abb`, see [XED inventory](XED-INVENTORY.md#linux-run-on-rustbox)) matched `ISA_SHA`. It gave the 925 declarations of the five folders and the CPUID gates of 53 ISA sets. The eight GNU expectation files at `3e4ea664` matched `GNU_SHA` and give 1,014 EVEX lines. The 18 disassembler and four assembly fixtures (`DIS_SHA`, `MC_SHA`) and the three LLVM files of the typed catalog check stay unverified until those trees are supplied. The table above was not re-run.

**Rustbox, 15 December 2026.** With the user's approval, `llvm/test/MC/X86` (666 files) and `llvm/test/MC/Disassembler/X86` (190 files) at `a8d64261bc4d45209be621bd01a4349aa99e50dd` were fetched to rustbox, and the census ran in full at `fa653b9` with `--llvm`, `--llvm-dis`, `--binutils` and `--patterns`. It used Python 3.14.4 with the tree's `bindings/python` and a `libvarcha.so` built from the same tree, under `python -I`. `ISA_SHA`, `DIS_SHA`, `MC_SHA`, `GNU_SHA` and the typed catalog's digest over its four GNU and three LLVM files all matched. Every figure of the table and of the census output was reproduced: 925 of 925 patterns, 5,920 published inputs and 14 literals, 1,196 minimal profiles and 2,121 missing-bit checks, 925 truncated and 16 malformed inputs, 6,058 default and strict matches with 124 older controls and eight structural U=0 records, six COPY corrections and 96 COMX flag overrides. The typed catalog check verified 443 forms in the five groups and 61 more from 182 published and eight LLVM MC cases, all 504. Nothing changed. The two `reserved-bf16-sae` literals take the reserved path, so the census asks the mnemonic selector to rebuild 6,122 inputs: 5,932 available census inputs and 190 additions. The [coverage ledger](../../coverage/x86.psv) and the [x86 evidence](EVIDENCE.md) still said 6,124, from before `7c16162`, and now say 6,122. The `--patterns` TSV feeds the extended [vector selection check](VECTOR-SELECT.md#independent-inputs-and-reproducibility).

## What the checks prove

The matcher uses EVEX map, opcode, mandatory prefix, ModR/M class, mode, W, vector length, b, U, vvvv, register-extension and mask restrictions from this XED subset. Every counted example must have exactly one matching declaration before calling Varcha. This is a matcher for these pinned fixtures. It does not evaluate arbitrary XED grammar or enumerate all bit combinations.

For each positive example the checker verifies strict decoding, availability, full length and advance, mnemonic, explicit operand count and kinds, normalized Intel text, memory width, immediate, opcode and ModR/M positions, explicit operand access, status flags, exact replay and canonical encoding. Intel text normalization permits whitespace, hexadecimal numerals, commuted scaled indices, GNU broadcast spelling, explicit EVEX markers and LLVM's `vbitrevb` spelling for `vbitrev`. A merging mask can read the previous vector destination. For [VPMLDSABFLYDQ](https://cdrdv2-public.intel.com/932753/319433-063-architecture-instruction-set-extensions-programming-reference.pdf#page=85), immediate bit 3 selects overwrite and upper bits survive encoding.

The first input for each declaration is also tested with its final byte missing. All 925 must return `TRUNCATED`. Sixteen separate malformed inputs test reserved lengths, register b, broadcast, masking, zeroing and vvvv. All must return `INVALID` in strict 64-bit mode.

For every CPUID alternative in the pinned files, the checker starts with just strict decoding and the required extension bits. It verifies the same form and operands and canonical bytes. Removing each required bit in turn must preserve structural decoding, set `available` false and make encoding fail with `PROFILE`. This includes the standalone AVX10.1 AUX and AVX10.2 AUX alternatives. These are synthetic feature tests, independent of host support.

## Gaps and source disagreements

* The GNU interleave files contain 60 high-half examples. The low byte and word forms are covered separately by 12 literals for register and memory sources at 128, 256 and 512 bits. See [ACE v2 / AVX10.3 section 5.1](https://x86ecosystem.org/wp-content/uploads/2026/11/ACE_v2_AVX10_3_Specification_public.pdf#page=27).
* The two remaining declarations are register `VCVTTBF162IBS` and `VCVTTBF162IUBS` with EVEX.b set. The XED `FIX_ROUND_LEN512()` rule selects ZMM operands. [Intel 361050-004, chapter 12](https://cdrdv2-public.intel.com/855340/361050-004-intel-avx10.2-spec.pdf#page=193) gives these truncating BF16 forms no rounding or SAE, and LLVM 21 rejects them, as for the non-truncating VCVTBF162IBS. Default decoding keeps `62f57f1868d3` and `62f57f186ad3` as structural ZMM records for replay, unavailable with an invalid-operand diagnostic. Strict decoding rejects them and checked encoding refuses them. The checker verifies this behavior under each profile for these two patterns. See the `reserved-bf16-sae` row of the [difference ledger](DIFFERENCES.psv).
* The 44 LLVM assembly COPY rows exercise older encodings. The disassembler COPY files cover all eight new XED declarations in both modes. Six expectations conflict with [Intel chapter 13](https://cdrdv2-public.intel.com/855340/361050-004-intel-avx10.2-spec.pdf#page=238) and XED. Four reverse the ModR/M register operands on store-direction VMOVD/W, and two give VMOVW stores a 32-bit memory width. The checker asserts both the exact upstream annotation after normalization and the corrected result for those six byte strings.
* For 96 enhanced compare examples, XED assigns ordinary compare flags. [Intel chapter 8](https://cdrdv2-public.intel.com/855340/361050-004-intel-avx10.2-spec.pdf#page=136) defines CF, PF, ZF, SF and OF as result flags and clears AF. The checker verifies that distinction and retains ordinary flags for 14 VCOMISBF16 examples.
* The 6,052 published inputs also include 80 older VEX examples, checked separately with the 44 COPY controls. Eight LLVM disassembler inputs use EVEX.U zero for YMM `VCVTTPS2QQS` or `VCVTTPS2UQQS` with SAE. The pinned XED declarations require U one. [Intel chapter 12](https://cdrdv2-public.intel.com/855340/361050-004-intel-avx10.2-spec.pdf#page=220) lists SAE on the ZMM forms.

## Structural YMM conversions

The eight U=0 inputs remain outside the 925-pattern total. Default decoding retains the six-byte register instruction with a YMM destination, XMM source, SAE and any explicit mask and zeroing. The checker compares the normalized Intel listing and exact replay with all eight LLVM fixtures. It also compares default decoding with a trailing NOP against strict decoding for all 6,058 positive inputs, including the 124 older controls and 14 literals. The two records agree after accounting for the profile option.

Strict decoding still reports `UNSUPPORTED` for the four 32-bit U=0 controls and `INVALID` for the four 64-bit controls. The default record is unavailable with an invalid-operand diagnostic under Varcha's pinned rules. It cannot be canonically encoded or assembled as a legal packed SAE form. This models the cited disagreement without claiming to have observed a hardware fault.

The exception requires map 5, opcodes 6C/6D, reserved V fields intact, U=0, b=1, LL=0 and register ModR/M, with W=0 and pp=1 for the single-precision sources above. [LLVM 21.1.0's TableGen records](LLVM-INVENTORY.md) also define `VCVTTPD2[U]DQSZ256rrb` (W=1, pp=0, XMM destination) and `VCVTTPD2[U]QQSZ256rrb` (W=1, pp=1, YMM destination) with a YMM source, and LLVM's own disassembler accepts all 36 of its U=0 records in both modes. Default decoding keeps these four mnemonics in the same structural form. Legacy modes require P0=F5. Long mode admits the corresponding register extension bits. It does not reinterpret APX extended memory indices, MVEX, ordinary U=1 ZMM conversions or W=0, pp=0. [The Rust matrix](tests/satcvtds.rs) checks both opcodes and the three W and pp layouts across all register pairs, masks and zeroing bits in 16, 32 and 64 bits, including zeroing with mask zero. The 110,592 combinations are internal consistency checks. Only the eight LLVM disassembler inputs and the LLVM TableGen records are independent evidence.

### Revision comparison

Run the optional [Rust comparison](../../tools/check_ymm_revision.rs) from the workspace root with Python and rustc. An archive is a trusted snapshot of the x86 backend from immediately before structural YMM support, with a compatible core API. Both readers build against the current core. The first command is self-contained. The second additionally compares all returned errors, instruction fields, operand arrays, effects and physical spans against that snapshot.

```sh
python -I -B tools/check_ymm_revision.py
python -I -B tools/check_ymm_revision.py --archive /path/to/previous/backends/x86
```

The matrix covers 3,538,872 complete inputs under both default and strict policy. It varies 16/32/64-bit modes and P0 bytes F5, A5 and FD. One sweep covers all P1/P2 pairs for opcodes 6C/6D with register and SIB ModR/M controls. The other covers every opcode and ModR/M byte at P1=79 and P2=18 or 9F, excluding repeated pairs. All 823,332 strict successes match their default records after normalizing the profile. The standalone run pins the remaining aggregate counts and checks every newly recognized case. The archived run also verifies all 3,538,872 strict outcomes individually and 3,537,480 unchanged default records or errors. The 1,392 intentional changes are reserved YMM register controls, 256 of them with the W=1 double-precision sources. Inputs are never executed.

## Typed catalog cross-check

The Python checker also looks up the decoded vector form and rebuilds it with the original operands and decorators. It compares the rebuilt ID, effects and canonical bytes for every example in the table. A separate [mnemonic selector](VECTOR-SELECT.md) check covers these examples plus the additional cases below. It compares decoded operands, effects, vector width and EVEX controls after selection. Some copies have equivalent shorter encodings outside the AVX10 catalog. The selected length cannot exceed the canonical length of the original. These inputs cover 443 form IDs, with multiple register and memory patterns sharing one ID.

A second fixture set covers another 61 IDs. Use the same LLVM revision for the two SM4 EVEX files and movrs-avx10-intel-64.s. Use the same GNU revision for the x86-64 Intel disassembly expectations for ace_v1, ace_v2, ace_op_fp and amx-avx512. The runner verifies a combined checksum. These files supply 182 applicable examples and four AMX controls. Eight additional LLVM MC 21.1.0 examples exercise the XMM and YMM forms of VMOVRSB, W, D and Q. Together the two sets reach all **504** discoverable [vector forms](src/vector_form.rs), including the [ACE operations](ACE.md). This equality measures coverage of the catalog, independently of the 925-pattern denominator above.
