# Active Intel XED decoder inventory

Every one of **24,277 mode and IFORM pairs** in the [pinned Intel XED kit](https://github.com/intelxed/xed/tree/65b44abb914477fa25fbe78f0dcc6abd4d6586f1) has a matching, available Varcha witness under a stated profile. At least one witness for **24,262** also passes strict decoding. The 15 remaining pairs are reserved prefetch hints. The unit is a form in a machine mode. A witness establishes a full-span decode and normalized instruction identity. A single witness cannot establish every operand combination, exception, CPU profile, semantic effect or editing path.

| Machine mode | ICLASS labels | IFORMs | Strict IFORMs | XED table slots | Slots with an available match | Observations |
|---|---:|---:|---:|---:|---:|---:|
| Legacy 16 | 1,837 | 7,575 | 7,570 | 8,053 | 8,050 | 29,373 |
| Legacy 32 | 1,837 | 7,575 | 7,570 | 8,053 | 8,050 | 34,692 |
| Long 64 | 2,017 | 9,127 | 9,122 | 10,836 | 10,834 | 65,797 |

| IFORM breakdown | Legacy 16 | Legacy 32 | Long 64 |
|---|---:|---:|---:|
| Legacy encoding space | 1,812 | 1,812 | 1,869 |
| VEX | 1,516 | 1,516 | 1,628 |
| EVEX including APX | 4,086 | 4,086 | 5,469 |
| XOP | 161 | 161 | 161 |
| Of these, extension BASE | 743 | 743 | 692 |
| Extension X87 | 146 | 146 | 146 |
| Extension MMX | 128 | 128 | 132 |
| Category SYSTEM | 49 | 49 | 52 |

The last four rows are filters on the preceding four spaces. Extension and category are independent XED classifications. Across all modes the kit contains 9,248 distinct IFORMs, 2,038 ICLASS labels, 109 extensions and 304 ISA-set labels. Use the [APX](APX-CENSUS.md), [AVX10](AVX-CENSUS.md), [non-APX source](XED-MORE.md) and [vendor](VENDOR.md) comparisons for different units and checks. Their counts overlap this inventory.

## How to reproduce

The [checker](../../tools/check_xed_inventory.py) uses the installed Python package and an **external**, test-only [C adapter](../../tools/xed_inventory.c). XED reads bytes as data. The checker uses no hardware instruction probes. No XED source, tables, scripts or dependencies enter the product.

1. Extract the [Intel XED ZIP](https://github.com/intelxed/xed/archive/65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip) and [mbuild ZIP](https://github.com/intelxed/mbuild/archive/1b437e409221a2b5703b4d8896baa20d43e4ba1a.zip) as sibling directories named `xed` and `mbuild`. Keep the XED archive. In the XED directory run `python -B mfile.py --shared --no-werror -j 2` with the default ISA configuration. Keep the build tree. See Intel's [build manual](https://intelxed.github.io/build-manual/).
2. Supply the [iced Intel fixture tree](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel), [LLVM MC X86](https://github.com/llvm/llvm-project/tree/a8d64261bc4d45209be621bd01a4349aa99e50dd/llvm/test/MC/X86), [LLVM disassembler X86](https://github.com/llvm/llvm-project/tree/a8d64261bc4d45209be621bd01a4349aa99e50dd/llvm/test/MC/Disassembler/X86) and [GNU gas i386 tests](https://gnu.googlesource.com/binutils-gdb/+/3e4ea664e87c9f406f22a4d8919274bcb5fe0d74/gas/testsuite/gas/i386/). The checker verifies normalized input fingerprints, the effective decoder database, the compiled table, the exact sample pool and the results.
3. From the Varcha root, use a Visual Studio x64 developer PowerShell with a matching wheel installed. These paths assume the sources are under `C:\refs`. Direct the adapter import library and DLL search to the same XED kit.

```powershell
$refs = "C:\refs"
$kit = "$refs\xed\obj\wkit"
$env:PATH = "$kit\bin;$env:PATH"
cl /nologo /O2 /W4 /WX /I "$kit\include" tools/xed_inventory.c "$kit\lib\xed.lib" /Fo:target/xed_inventory.obj /Fe:target/xed_inventory.exe
python -I -B tools/check_xed_inventory.py --oracle target/xed_inventory.exe --xed-tree "$refs\xed" `
  --xed "$refs\xed-65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip" --iced "$refs\iced\src\UnitTests\Intel" `
  --llvm "$refs\llvm-project\llvm\test\MC\X86" --llvm-dis "$refs\llvm-project\llvm\test\MC\Disassembler\X86" `
  --binutils "$refs\binutils-gdb\gas\testsuite\gas\i386" --report target/xed-inventory
cargo test -p varcha-x86 --all-features --test xed_inventory
```

The [four Rust regressions](tests/xed_inventory.rs) also run without external inputs. Omit `--report` for a check without TSV output. The optional reports can be joined on mode, IFORM, slot and hex input.

* `forms.tsv` covers the full 27,744-pair Cartesian product. The excluded 3,467 pairs have no active declaration in that mode.
* `slots.tsv` covers all 33,801 mode and table-slot pairs, including each exclusion reason, XED pattern, space, category, extension, ISA set and counts with and without strict validation. Repeated range patterns are distinguished by slot and witness.
* `inputs.tsv` lists each distinct input, first source location and matching slots in each mode. An empty field means neither tested chip interpretation yielded a full-span decode in that mode.
* `witnesses.tsv` records each of 129,862 unique mode, slot and input triples with chip selection, profile adjustment, XED and Varcha Intel text, numeric code, strict result, canonical bytes and independent re-decode outcome.

### Linux run on rustbox

On 14 December 2026 the checker ran on rustbox (Linux 7.0.0 x86-64, Intel Core Ultra 7 265) with Python 3.14.4 and a wheel built from this tree (rustc 1.100.1, `CARGO_INCREMENTAL=0`), installed in a virtual environment under `target/`.

* **XED inputs.** The ZIP was made with `git archive --prefix=xed-65b44abb914477fa25fbe78f0dcc6abd4d6586f1/` from that commit (SHA-256 `db5ac8f447d8409a242185399a8f145e38f5019507353daa1a8b78860fe035bc`). Its bytes differ from GitHub's archive, but the checkers pin member contents, and every member they read matched. mbuild was `c40618acd549e6ae2569a84eaf0407f64dc7b6b2`, not the pinned `1b437e40`. Step 1 ran with `python3 -B mfile.py --shared --no-werror -j 12` and GCC 15.2. The effective database (11,243 records, `DB_SHA`) and the compiled table (11,267 slots, `SLOTS_SHA`) match their pins, so the mbuild difference does not reach the inventory. A second shared kit built from the same commit elsewhere on the host gives the same table.
* **Adapter.** Use clang 21.1.8 in place of `cl`, with the library path recorded in the binary:

  ```sh
  kit="$refs/xed/obj/wkit"
  clang -O2 -Wall -Wextra -Werror -I "$kit/include" tools/xed_inventory.c -L "$kit/lib" -lxed \
      -Wl,-rpath,"$kit/lib" -o target/xed_inventory
  ```

* **Pool.** The LLVM MC test trees at `a8d64261` were not on the host. For this run, the 5,021 inputs whose first source is an LLVM fixture were taken from the `inputs.tsv` of an earlier report. The other 68,273 were read from the pinned iced, XED and GNU trees with the checker's own readers and fingerprints. The checker's `POOL_SHA` accepted the combined pool. Everything after the pool check ran unchanged and passed, including `RESULT_SHA`. That covers every figure on this page, the LOCK, feature, REX2 and privilege comparisons, and the APX layout check. The [operand client](#operand-level-comparison) reproduced its table on the new `witnesses.tsv`. The LLVM fixture fingerprints themselves stay unverified until those trees are supplied.
* **Report consumers.** On the same report, [check_scalar_cpuid.py](../../tools/check_scalar_cpuid.py) and [check_rex2_cpuid.py](../../tools/check_rex2_cpuid.py) reproduce the [scalar](CPUID-SCALAR.md) and [legacy](CPUID-LEGACY.md) figures. The XED-ZIP checkers [check_xed.py](APX-XED.md), [check_apx_census.py](APX-CENSUS.md), [check_xed_more.py](XED-MORE.md) without `--llvm`, and [check_redundant_selectors.py](SIMD0F.md) reproduce their figures.
* **Vector checkers.** [check_vector_cpuid.py](../../tools/check_vector_cpuid.py) and [check_vector_witnesses.py](../../tools/check_vector_witnesses.py) first failed on the six `reserved-bf16-sae` witnesses (`62f57f1868d3` and `62f57f186ad3` in each mode), because they predated that rule. Both now check exactly those six against the reviewed unavailable outcome, through `RESERVED_SAE_WITNESSES` and `check_reserved_sae` in this checker. Both pass on this report. See [CPUID-VECTOR](CPUID-VECTOR.md#independent-comparison) and [VECTOR-SELECT](VECTOR-SELECT.md#xed-witness-audit) for the counts the six change.

**Frozen tree, 15 December 2026.** The run was repeated at `5c57eff`, the 0.1 freeze `cb78719` plus a link fix in a shipped evidence page, with that tree's x86-64 wheel from the [Linux package run](../../coverage/EVIDENCE.md#gnulinux-packages-on-rustbox). XED and mbuild were extracted again from the same ZIPs and built with the same command, and the adapter with the same clang command. The LLVM MC test trees at `a8d64261` are still not on the host, so the 5,021 LLVM-first inputs again came from the committed `inputs.tsv` and the other 68,273 from the pinned trees. `DB_SHA`, `SLOTS_SHA`, `POOL_SHA` and `RESULT_SHA` pass and every figure on this page is reproduced. The new `inputs.tsv` is byte-identical to the committed one. On the new report the operand client reproduces its table and totals, the [family client](FAMILIES.md#reproduce) its table, and the scalar, REX2 and vector CPUID checkers, `check_vector_witnesses.py`, `check_xed.py`, `check_xed_more.py` without `--llvm` and `check_redundant_selectors.py` their figures. The vector checkers keep 85,561 direct CPUID expressions and 129,850 canonical and 93,521 selected witnesses over 3,614 IDs. Only `check_apx_census.py` reports figures that differ from the 14 December run: 28 CPUID expressions, 4,005 two-test and 22 two-or-three-test groups, where that run had 27, 4,007 and 20. `a8b3f05` (A5, merged at `c598cab`) moved them. It gave the EVEX LDTILECFG and STTILECFG the ACE alternative that XED declares in `datafiles/ace-1/cpuid.xed.txt`, and the checker now reads that line. This is a correction, recorded in [APX-CENSUS](APX-CENSUS.md#cpuid-requirements). A5's COMX change (`5668c6e`) moves nothing here, since all 216 COMX witnesses have EVEX.L'L = 0. The LLVM fixture fingerprints remain unverified.

**LLVM MC trees, 15 December 2026.** With the user's approval, `llvm/test/MC/X86` (666 files) and `llvm/test/MC/Disassembler/X86` (190 files) at `a8d64261bc4d45209be621bd01a4349aa99e50dd` were fetched to rustbox. The checker then ran unchanged at `fa653b9`, with `--llvm` and `--llvm-dis` pointing at these trees, so its own readers took all 73,294 inputs from the pinned iced, XED, LLVM and GNU trees. No input came from a recorded report. XED and mbuild were extracted again from the same ZIPs and built with the same command, and the adapter with the same clang command. The Python package was this tree's `bindings/python`, placed on the path of a virtual environment under `target/` so that `python -I` still applies, with `VARCHA_LIBRARY` naming a `libvarcha.so` from `cargo build --release -p varcha-c` (rustc 1.100.1, `CARGO_INCREMENTAL=0`). No wheel was built.

* **Inventory.** The LLVM fixture fingerprints are now verified on this host: `LLVM_SHA` (`a6383dfa…`) over the 28 files read through [check_xed_more.py](XED-MORE.md#llvm-comparison), and `DIS_SHA` (`413b8adb…`) and `MC_SHA` (`511ad645…`) over the 18 disassembler and four assembly files read through [check_avx_census.py](AVX-CENSUS.md). `ICED_SHA`, `GAS_SHA` and the census's `GNU_SHA` also match. `DB_SHA` (`69fdb089…`, 11,243 records), `SLOTS_SHA` (`06103697…`, 11,267 slots), `POOL_SHA` (`6ce371fb…`, 73,294 inputs) and `RESULT_SHA` (`c402d4ca…`, 129,862 observations) pass. Every figure on this page is reproduced, as are the LOCK, feature, REX2, privilege and APX layout lines of the frozen-tree run. The 5,021 inputs whose first source is an LLVM fixture are now read from the trees, and the new `inputs.tsv` is byte-identical to the committed one (SHA-256 `71bb8f7d…`). Nothing changed.
* **Report consumers.** On the new report the consumers of the frozen-tree run reproduce their output line for line. These are the scalar, REX2 and vector CPUID checkers, `check_vector_witnesses.py`, `check_xed.py`, `check_apx_census.py` (28 CPUID expressions, 4,005 two-test and 22 two-or-three-test groups), `check_xed_more.py` without `--llvm` and `check_redundant_selectors.py`. The [operand client](#operand-level-comparison) reproduces its table and totals, and the [family client](FAMILIES.md#reproduce) its table. Both [Haruspex](../../coverage/x86-profiles.md) passes match on this tree.
* **Checks that waited on the trees.** [check_avx_census.py](AVX-CENSUS.md) with `--llvm` and `--llvm-dis` passes and reproduces its table (925 of 925 patterns, 5,920 published inputs and 14 literals). [check_xed_more.py](XED-MORE.md) with `--llvm` reproduces all 5,226 LLVM cases and 14,915 feature comparisons. The x86 fixture tests that `tools/references.py --llvm --llvm-x86 PATH --binutils-i386 PATH` adds pass: six `llvm_x86_files_*` tests ([ACE](ACE.md) v1, [AVX10.2 AUX](AVX10-AUX.md), [BMM](AVX10-MATRIX.md), AVX10.2, BF16 and SATCVTDS) and five `binutils_i386_files_*` tests. The x86 part of that runner also ran. Its ignored tests pass, including the comparisons with LLVM MC 21.1.8, and so do its iced examples except the two named below. The full runner stops earlier, on two A64 tests in `backends/arm/tests/effects_ledger.rs` that need inputs absent here (`VARCHA_LLVM_RECORDS`, `qemu-system-aarch64`). Those tests are outside this inventory.
* **Differences.** No decoder difference appeared, and no product code changed. Two consumers that had not run since `7c16162` failed on counts from before it. That change made the six EVEX.b witnesses of VCVTTBF162IBS and VCVTTBF162IUBS unavailable (`reserved-bf16-sae`). The [vector selection](VECTOR-SELECT.md#independent-inputs-and-reproducibility) check with the census TSV now expects 1,113 checked and 2 unavailable first examples, not 1,115 and none. The XED part of the [scalar selection census](SCALAR-SELECT.md#independent-checks) now counts the six as `reserved-bf16-sae` beside the four MONTMUL structural rows, with 93,521 vector candidates. Both name the reviewed records by their bytes. The census's selector total (6,122, was 6,124) and three coverage rows were corrected for the same reason. Separately, `check_info` and `check_decoder --fixed01-effects` (iced instruction-info flags and operand access) fail on effect refinements of `31b593a`. These include VM entry and VMRUN flags, the interrupt flags image, SHLD and SHRD with a masked count of zero, and the conditional read of a VEX gather destination. They are A3 effects, already reviewed in the [iced effects client](../../benchmarks/comparison/src/bin/check_effects.rs), and are outside A1. Later the same day both checkers were brought up to date, and the zero-count double-shift difference turned out to be a product bug, now fixed (see [INSTRUCTION-INFO](INSTRUCTION-INFO.md#differences-asserted-individually) and [FIXED01](FIXED01.md#verification)). `check_decoder` without the effects options passes, with its seven reviewed iced categories.

## Denominator and matching rules

The checker reads [XED's effective database](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/pysrc/read_xed_db.py) before collecting samples. The pinned build yields 11,243 effective records after deletion and version resolution. Four 0F 1C patterns each cover REG 1 through 7. These 24 additional slots reconcile to the library's 11,267 decoder entries excluding the invalid sentinel. The adapter returns XED's own slot index and IFORM via the [public decoder API](https://intelxed.github.io/ref-manual/group__DEC.html). The checker joins declarations in IFORM order and requires actual XED witnesses to cover the precise set of eligible slot and mode pairs. No Varcha table or result determines eligibility.

For each legacy mode, explicit XED MODE restrictions exclude 3,188 slots and legacy REX or REX2 requirements exclude another 26. A W bit inside VEX or EVEX is independent of the legacy REX rule. For long mode, MODE excludes 423, 16-bit addressing excludes two and six Pentium-only LOOPcc slots are outside the processor's modes. All **26,942** eligible pairs have an XED witness. Every IFORM is represented in at least one mode.

The pool unifies 18 iced test files, the XED, GNU and LLVM samples from the earlier comparisons, three additional GNU ACE and AMX listings and literal supplements. Examples include low-register interleaves, REX2 stack operations, MOVRS, MSR and alternate NOP slots. The supplements add 101 unique byte strings and reach 68 additional mode and IFORM pairs. Inputs are unchanged and retried in all three modes. The checker accepts only complete XED spans and uses XED's interpretation for that mode, even when it differs from the original fixture's mode. XED's `ALL` and unspecified chip settings contribute 129,381 and 469 distinct observations respectively. Six historical LOOPcc examples under `PENTIUM` contribute another 12.

Of 73,294 unique inputs, 67,148 produce at least one full XED span. The other 6,146 are outside the direct comparison. Their first-source labels identify 5,190 iced KNC cases, 502 iced cases with NoInvalidCheck, 131 other explicit decoder-option cases, 319 additional iced inputs and four distinct LLVM YMM SAE strings documented in [AVX10](AVX-CENSUS.md). These are **unmeasured here**. A missing full XED span leaves Varcha support undetermined.

The comparison starts at IP 4096 with the default x86 profile in the corresponding mode. It selects MPX, the short UD0 interpretation, P5 repetition or reserved NOPs by independent XED form or chip. It disables BMI1, LZCNT or SEV-ES for BSF, BSR or VMMCALL fallbacks where needed, and selects no-pause or no-wbnoinvd for the older hints. It repeats every observation with strict encoding enabled. It normalizes explicit condition-code aliases, string and LOCK prefixes, ZU, register-width suffixes and historical spellings. For 93,455 matching observations it also checks the ordered MMX, vector, tile, bounds or mask register names in both renderings.

### Register names and order

Of the 129,847 matching observations, 91,011 display a general register or IP in at least one rendering. The checker compares their spelling and order together with the vector, MMX, tile, bounds and mask registers, including address registers. It finds **89,995** direct matches. The [assembler width policy](FORMAT.md#register-widths) accounts for 162 of these matches. The remaining 38,836 observations display no GPR or IP. This check compares text and leaves immediates, segment names, control registers and physical dependencies to separate tests.

The 1,016 differences have independent count assertions. A new difference outside these categories fails the check.

| Observations | Difference |
|---:|---|
| 401 | Varcha displays the implicit accumulator on LODS, STOS and SCAS. |
| 183 | Varcha displays DX and the address register on INS and OUTS. |
| 57 | XED names fixed inputs to INVLPGA, VMLOAD, VMRUN, SKINIT, PVALIDATE, PSMASH, RMPADJUST and RMPUPDATE. |
| 270 | Reserved NOPs display non-operative ModRM fields in different orders or omit them. |
| 40 | UD0 and UD1 select different register widths with the same physical indices. |
| 32 | MOV to a segment register displays the encoded source width. The selector consumes 16 bits. |
| 8 | LSL has a 64-bit destination. Varcha keeps the corresponding 64-bit source spelling accepted by GNU as and LLVM, while XED prints a 32-bit source. The selector consumes 16 bits. |
| 21 | MPX keeps a 64-bit address despite 67, including RIP-relative operands. |
| 4 | BNDSTX groups the index with the memory base. XED prints the index after the bounds register. |

## Operand-level comparison

The [operand client](../../benchmarks/comparison/src/bin/check_xed_operands.rs) reads `witnesses.tsv` and parses XED's Intel listing of every observation into registers, memory operands, immediates, branch targets, far pointers and EVEX and APX decorators. A memory operand has an effective segment, base, index, scale, displacement modulo the address width, size and broadcast count. Varcha's side is built from the decoded record in the same mode, profile and IP, not from its formatter. The broadcast count comes from the form's `op_info`.

```powershell
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features operands-check --bin check_xed_operands -- target/xed-inventory/witnesses.tsv
```

| Mode | Observations | All operands equal | Equal after reviewed categories | Unexplained |
|---|---:|---:|---:|---:|
| 16 | 29,373 | 27,183 | 2,190 | 0 |
| 32 | 34,692 | 32,464 | 2,228 | 0 |
| 64 | 65,797 | 52,139 | 13,658 | 0 |
| Total | 129,862 | 111,786 | 18,076 | 0 |

The client compared 213,046 registers and 80,181 memory operands with 77,995 bases, 43,286 indexes, 52,068 nonzero displacements, 79,453 sizes, 39,861 effective segments and 5,881 broadcasts. It also compared 18,991 immediates and targets, 16 far pointers, 53,821 writemasks, 14,686 zeroing bits, 3,246 rounding or SAE controls and 1,088 default flag values.

Each remaining difference belongs to one of 21 categories in the [difference ledger](DIFFERENCES.psv). Six are listing conventions with the same meaning, for example the writemask that XED prints as a separate operand of a gather. Six concern implicit operands that one engine lists and the other omits. Nine are reviewed differences of operand model, such as the 16-bit selector register widths, MPX address width and reserved NOP fields. An observation can belong to more than one category. The client also requires every Varcha record that is unavailable for execution to fall in one of three availability categories: MONTMUL with 16-bit addressing (4 observations), RMPQUERY in the legacy modes (2) and EVEX.b on the truncating BF16 register forms (6). It fails if a category's count differs from the ledger or if any difference is left unexplained. The [ledger test](tests/differences.rs) decodes every example offline.

## Outcomes and differences

* **129,847** observations agree on normalized identity and are available. All retain their full input span for replay, and fresh numeric construction produces identical bytes to checked encoding. Of these, 99,270 encode byte-for-byte and 30,577 canonicalize. Preserving explicit NOP widths and placing 67 before the MOVUPD selector affects [ten witnesses](ENCODER.md), seven of which now match their inputs exactly. Changed encodings must re-decode to the same Varcha code, modifiers, mnemonic, operands, effects and flow and remain stable on re-encoding. For PC-relative memory the absolute target controls equality. Of these matching observations, 129,794 also pass strict validation. Strict mode rejects 24 reserved 0F 0D hints in groups 3 through 7 and 29 nonzero-group 0F 1F NOPs. The latter share IFORMs with ordinary group-zero NOPs.
* **Four** [MONTMUL](VENDOR.md) examples use 16-bit addressing. They cover slot 2058 in both legacy modes. Varcha exposes a structural instruction with replay, refuses checked emission and rejects it in strict mode. The same IFORM has an available witness using 32-bit addressing in each mode.
* **Four** observations of F3 0F 01 FD, including a redundant REX example, map to RDPRU in XED. Varcha follows the [AMD RMPQUERY assignment](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=482), decoding two in long mode and preserving two legacy examples as unavailable with an invalid-mode fault. Strict decoding rejects the legacy pair. Plain RDPRU is covered in all three modes.
* **One** older no-pause interpretation of F3 47 90 is a NOP in XED. Varcha preserves REX.B as XCHG R8D, EAX on this profile. Both engines have a PAUSE interpretation under modern profiles.
* **Six** observations set EVEX.b on the register form of VCVTTBF162IBS or VCVTTBF162IUBS, one of each in every mode. XED's pattern admits them with a fixed 512-bit length. Intel gives these conversions no SAE and LLVM rejects them, so Varcha keeps unavailable structural records and strict decoding rejects them. The same IFORMs have available witnesses without EVEX.b.

None of these fifteen differences supplies a positive IFORM match. The [operand client](#operand-level-comparison) checks the unavailable records against three reviewed availability categories of the [ledger](DIFFERENCES.psv).

XED re-decodes canonical bytes under the original chip selection. For **24,270** mode and IFORM pairs a canonical witness preserves the exact XED IFORM. Four long-mode [(V)PCMPISTRI](https://www.felixcloutier.com/x86/pcmpistri) pairs normalize W to zero, with the same XED mnemonic and operands. Three 16-bit [MPX register checks](MPX.md) omit 67, which the Intel SDM volume 1 appendix E says register forms ignore. XED requires that prefix for these register checks. The checker records both outcomes explicitly. Other spelling changes are limited to redundant size prefixes, 32 legacy VPERMIL2 raw immediates with an ignored high register bit, and 21 MPX overrides for which Varcha preserves the architectural 64-bit address. Original replay is independently checked in each case.

This scope excludes other XED builds, chip configurations beyond those listed, VM state, runtime faults, combinations of unused encoding bits, and forms absent from this kit. In particular KNC, historical dialects and vendor extensions have independent [option coverage](../../benchmarks/comparison/OPTIONS.md).

## Adding LOCK

The same command checks a second input for every original observation.
Prepend F0 before the existing prefixes. Lower the start IP by one so that
the next IP and relative targets stay fixed. Preserve the original XED chip
choice and Varcha feature profile. This includes redundant prefix cases.

| Mode | XED permits | XED rejects within 15 bytes | Overlong | Permitted with different canonical bytes |
|---|---:|---:|---:|---:|
| 16 | 1,738 | 27,634 | 1 | 560 |
| 32 | 1,779 | 32,912 | 1 | 600 |
| 64 | 7,229 | 58,567 | 1 | 861 |
| Total | 10,746 | 119,113 | 3 | 2,021 |

All 129,859 in-limit cases preserve their code, operands, advance to the
same next IP and replay the entire prefixed span. For each of the 119,113
forbidden cases the default decoder reports `LockUse::Forbidden`, an
invalid-opcode fault and an unavailable instruction. Strict decoding fails
and encoding refuses the result. For each permitted case both decoders
accept the form, checked encoding is stable and XED reads the same mnemonic
from the canonical bytes. The last column is a subset of the first column.
All three overlong cases fail in both Varcha modes.

The 19 accepted mnemonics match the [LOCK instruction list](https://www.felixcloutier.com/x86/lock).
The samples are unevenly distributed, with 8,776 accepted ADD cases.
This comparison checks decoder policy. It does not characterize behavior
on a specific processor or cover every prefix order. The default profile
keeps the [AMD RMPQUERY](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=484)
reading of F3 0F 01 FD in all modes, including when LOCK is added.
In legacy modes both violations are visible. See the [fixed-selector
tests](tests/fixed01.rs) and [LOCK PREFETCHW regression](tests/diagnostics.rs).

## Feature exclusions

Each comparison starts with the original XED chip and Varcha profile.
Disabling the named option must leave the entire input available for
replay and preserve the code, modifiers and operands. The instruction must
be unavailable for execution on that profile and checked encoding must
refuse it. Slot counts include the machine mode.

| Scope in the pinned XED database | Slots | Mnemonics | Varcha codes | Feature exclusions |
|---|---:|---:|---:|---:|
| MMX ISA sets or an MMX operand, with EMMS and excluding 3DNow! | 541 | 88 | 103 | 737 |
| 3DNOW including FEMMS | 147 | 25 | 25 | 175 |
| APX ISA sets | 2,460 | 178 | 1,698 | 4,150 |

The MMX rows span 179 slots in each legacy mode and 183 in long mode.
They cover the [102 legacy forms](MMX.md) and PALIGNR on map 0F 3A.
All require MMX. Removing SSSE3 independently excludes 118 SSSE3MMX
examples. The backend treats SSE and SSE2 as baseline. 3DNow! has separate
capability bits. Its check disables both 3DNow! and the extended set.

The [APX inventory](APX-CENSUS.md) counts patterns in the pinned files.
This run uses all matching examples from the larger pool. Within it,
**528 map-4 slots** cover ADC, ADD, AND, OR, SBB, SUB and XOR. The checker
compares 912 examples against the XED ND and NF fields, explicit operand
count, architectural flag writes and incoming carry reads. The count of
Varcha codes depends on the operand widths present in each pool.

## REX2 on map 0

[REX2](https://cdrdv2-public.intel.com/784266/355828-intel-apx-spec.pdf#page=19)
also modifies ordinary legacy instructions without adding APX slots.
For the same seven ALU names plus CMP and TEST, the checker starts from
the shortest XED witness per 64-bit legacy slot, breaking ties by bytes.
The 177 slots include 35 LOCK forms. Preserve legacy prefixes, replace any
REX by REX2 and vary all 128 payloads with the map bit clear.

| Cases | Outcome |
|---:|---|
| 20,160 | Complete at the initial length |
| 2,240 | Short by two bytes after W overrides a 16-bit operand size |
| 256 | Reserved for REX2 on A8 and A9, identified by XED `NOREX2=1` |

Adding two zero bytes to each short case yields another full-span match.
The 22,400 successes cover 175 slots. XED agrees on the slot and the
register spellings in operand order. Removing APX excludes all 22,400.
Canonical encoding preserves 2,384 inputs byte for byte and changes
20,016. Varcha rechecks operands, effects, modifiers and byte stability.
XED returns the original slot and listing for all 2,500 distinct canonical
outputs. These counts apply to the selected source operands. The sweep
does not exhaust ModRM, address or immediate values.

## Privilege metadata

The [installed comparison](../../tools/check_xed_inventory.py) pins the CPL field
of all 11,267 decoder slots. XED assigns 108 slots to CPL 0 and 11,159 to
CPL 3. Comparing one witness per eligible mode and slot gives 26,942 cases.
At CPL 3 without extra execution facts, 26,909 ring-zero classifications
agree. The remaining 33 fall into the following sets.

| Mode | XED CPL 0 | Both require ring zero | Depends on execution state | Additional ring-zero requirements |
|---|---:|---:|---:|---:|
| 16 | 60 | 56 | 4 | 7 |
| 32 | 60 | 56 | 4 | 7 |
| 64 | 89 | 85 | 4 | 7 |

* Per mode, the two MONITOR slots, MWAIT and VMCALL depend on state.
  Supplying restricted MONITOR access or native VMX root operation in
  the test resolves all twelve cases to a ring-zero requirement.
* VMRUN, VMLOAD, VMSAVE, STGI, CLGI and SKINIT have AMD privilege rules.
  See the respective exception tables in [AMD APM volume 3](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=503).
  [ENCLV](https://www.felixcloutier.com/x86/enclv) also requires CPL 0.
  Its nonzero-CPL exception is #UD. These seven forms in three modes
  account for all 21 additional cases.

This compares one bit of privilege metadata. The tests do not infer
processor state from a decoded opcode. An unset bit cannot prove that
user-mode execution will succeed. Neither the inventory nor the diagnostics
tests execute any of these samples.
