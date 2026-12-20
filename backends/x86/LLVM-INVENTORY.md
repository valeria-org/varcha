# LLVM-derived x86 instruction inventory

This inventory is independent of the [pinned XED kit](XED-INVENTORY.md). It starts from every x86 instruction record that LLVM 21.1.0's disassembler tables include, assembles a representative encoding of each record with LLVM, and checks Varcha's decoder, encoder and typed assembler on those bytes. XED reads the same bytes as a third listing. Reference data stays in `target/`. Nothing here is generated into product source.

## Reproduce

The installed `llvm-tblgen` and `llvm-mc` are LLVM 21.1.0. Dump the records of the matching release. A newer `llvm-project` checkout cannot be read by the 21.1.0 TableGen.

```sh
git -C llvm-project archive llvmorg-21.1.0 llvm/include/llvm llvm/lib/Target/X86 \
    | tar -x -C target/llvm/src21 --wildcards '*.td'
llvm-tblgen -dump-json -I target/llvm/src21/llvm/include -I target/llvm/src21/llvm/lib/Target/X86 \
    target/llvm/src21/llvm/lib/Target/X86/X86.td -o target/llvm/x86-21.json
python tools/llvm_x86_inventory.py target/llvm/x86-21.json --llvm-mc llvm-mc \
    --xed target/xed_inventory.exe --out target/llvm/inventory.tsv
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features llvm-check \
    --bin check_llvm_x86 -- target/llvm/inventory.tsv
```

The JSON dump has SHA-256 `b9bff4ed…62be2c14a` and the resulting TSV for all three modes `0b33a238…d9b5edff0`. `--xed` runs the [XED adapter](../../tools/xed_inventory.c) with chip `ALL`. The comparison needs that column, because XED arbitrates several ledger categories: without it, those rows stay unexplained and the check fails. The generator covers all three modes by default. On 14 December the regenerated TSV matched the hash above and the check passed on the merged tree.

The same day on rustbox (Linux 7.0.0 x86-64), the installed `llvm-tblgen` and `llvm-mc` were 21.1.8. The records still come from the `llvmorg-21.1.0` sources (`3623fe66`), and `--xed` took the Linux adapter of the [XED inventory](XED-INVENTORY.md#linux-run-on-rustbox). The steps above gave a dump with SHA-256 `a8d1d6b7fd81c55fe7a744e802453e302c731eccd59f0f66530885ba1009f1c2`. The recorded `b9bff4ed…62be2c14a` came from `.td` files that `git archive` extracted with CRLF line endings on Windows. The two dumps differ only by 629 `\r` inside code fragments (`PredicateCode`, `XFormFunction`, `ImmediateCode`, `AltOrderSelect` and `GISelPredicateCode`). Converting the extracted files to CRLF reproduces `b9bff4ed…62be2c14a` exactly with TableGen 21.1.8, so 21.1.8 and 21.1.0 dump the same records. The generator reads none of those fields. The TSV regenerated from the LF dump has the recorded SHA-256 `0b33a238…d9b5edff0` and is byte-identical to the Windows TSV. On it, `check_llvm_x86` reproduced the table below with no unexplained row.

## Method

[The generator](../../tools/llvm_x86_inventory.py) keeps the 20,677 records that are neither pseudo-instructions nor code-generation-only. It writes Intel-syntax candidates from each record's `AsmString` and operand types, with and without the `{evex}`, `{vex}`, `{vex3}`, `{nf}` and `{rex2}` pseudo-prefixes and with low and high registers, and assembles them with `llvm-mc --show-encoding --show-inst`. It keeps the first candidate whose MCInst is the record itself. For records the assembler never selects, such as the `_REV` direction forms, it patches the opcode, ModRM, W, L, pp, b, mask and zeroing fields of an assembled sibling and keeps a candidate only if LLVM's own disassembler decodes the full span as that record. Every kept encoding is then disassembled with `--output-asm-variant=1 --print-imm-hex` to obtain LLVM's listing. The inventory covers long mode and both legacy modes.

[The comparison](../../benchmarks/comparison/src/bin/check_llvm_x86.rs) decodes each encoding with the default profile at IP 0, requires the full span, compares the mnemonic and every operand semantically with LLVM's listing, compares the operands again with XED's listing, encodes the record from its form ID and rebuilds it from its mnemonic through `select` or `select_vector`. Operand comparison uses the same parser and fields as the [XED operand client](XED-INVENTORY.md#operand-level-comparison). Every remaining LLVM difference must belong to an `llvm-mc` category of the [difference ledger](DIFFERENCES.psv) with its exact per-mode count. Every XED difference must belong to an existing `xed-operands` category.

## Results

Counts are LLVM records in each mode. *Decoded* means the full span. *Equal* means every operand, decorator and the mnemonic agree with LLVM's listing directly. *Reviewed* means the remaining difference is a ledger category. The last column compares XED's listing of the same bytes.

| Group | Mode | Records | Built | Decoded | Available | Equal | Reviewed | Unexplained | XED equal or reviewed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| APX | 64 | 1,914 | 1,914 | 1,914 | 1,914 | 1,720 | 194 | 0 | 1,914 of 1,914 |
| AMX | 64 | 65 | 65 | 65 | 65 | 65 | 0 | 0 | 40 of 40 |
| AVX10.2 | 64 | 2,320 | 2,320 | 2,320 | 2,302 | 2,300 | 20 | 0 | 2,302 of 2,302 |
| AVX10.2 | 32 | 2,272 | 2,272 | 2,272 | 2,254 | 2,253 | 19 | 0 | 2,254 of 2,254 |
| AVX10.2 | 16 | 2,272 | 2,272 | 2,272 | 2,254 | 2,253 | 19 | 0 | 2,254 of 2,254 |
| AVX-512 | 64 | 12,327 | 12,327 | 12,327 | 12,327 | 12,249 | 78 | 0 | 12,327 of 12,327 |
| AVX-512 | 32 | 12,263 | 12,244 | 12,244 | 12,244 | 12,152 | 92 | 0 | 12,244 of 12,244 |
| AVX-512 | 16 | 12,263 | 12,244 | 12,244 | 12,244 | 12,152 | 92 | 0 | 12,244 of 12,244 |
| VEX | 64 | 1,606 | 1,606 | 1,606 | 1,606 | 1,593 | 13 | 0 | 1,606 of 1,606 |
| VEX | 32 | 1,557 | 1,553 | 1,553 | 1,553 | 1,539 | 14 | 0 | 1,553 of 1,553 |
| VEX | 16 | 1,557 | 1,553 | 1,553 | 1,553 | 1,539 | 14 | 0 | 1,553 of 1,553 |
| XOP | 64 | 202 | 202 | 202 | 202 | 186 | 16 | 0 | 202 of 202 |
| XOP | 32 | 176 | 176 | 176 | 176 | 160 | 16 | 0 | 176 of 176 |
| XOP | 16 | 176 | 170 | 170 | 170 | 154 | 16 | 0 | 170 of 170 |
| Legacy | 64 | 2,122 | 2,081 | 2,070 | 2,069 | 1,967 | 114 | 0 | 2,069 of 2,069 |
| Legacy | 32 | 1,853 | 1,810 | 1,800 | 1,799 | 1,715 | 95 | 0 | 1,799 of 1,799 |
| Legacy | 16 | 1,853 | 1,421 | 1,412 | 1,410 | 1,343 | 78 | 0 | 1,410 of 1,410 |

The 16- and 32-bit passes omit APX, GPR64 operands and legacy REX.W, and use `i386-unknown-unknown-code16` and `i686` triples. The AVX-512 records divide into F (6,807 in long mode, including 714 VL forms that name only `HasVLX`), BW 1,428, DQ 937, FP16 2,141, CD 114, VBMI 81, VBMI2 354, VNNI 108, BF16 81, IFMA 54, VPOPCNTDQ 54, BITALG 48, GFNI 72, VAES 24, VPCLMULQDQ 6 and VP2INTERSECT 18. LLVM 21 also keeps the Knights Mill 4FMAPS and 4VNNIW records, which are included under F.

XED reads 56,501 of the encodings that Varcha decodes across the three modes, including those 384. All of them agree with Varcha after XED's reviewed categories, for example the writemask operands of gathers and the implicit ST(0) of x87 forms. XED has no listing for the 25 historical AMX-TRANSPOSE encodings, the YMM rounding encodings below and some prefix-only records.

### Encoder and typed assembler

For every available record, encoding from the decoded form ID succeeded. It reproduced LLVM's bytes except for 8 AVX-512 and 2 VEX records in each legacy mode, 121 legacy records in 16-bit mode and 1 in long mode. Those re-encode canonically, mostly by dropping an operand-size or address-size prefix that has no effect, and decode to the same instruction. Rebuilding from the mnemonic through the typed selectors succeeded for every AVX-512, AVX10.2, AMX, VEX and XOP record in every mode. It returned the original bytes for 12,224 AVX-512, 2,296 AVX10.2 and 50 AMX records in long mode. The others select an equally valid shorter VEX or legacy encoding.

The checker rebuilds scalar records with `Mnemonic::of` and `Modifiers::of`, which recover the qualified selector and every stated option from the decoded record. Every available record in every group and mode now rebuilds. The same bytes come back for 1,239, 1,744 and 2,012 legacy records in 16-, 32- and 64-bit mode and 1,808 APX records. The others select an equally valid shorter or canonical encoding. The four gaps reported here earlier are closed and tested in [rebuild_select.rs](tests/rebuild_select.rs) with LLVM encodings:

* CCMP and CTEST default flags are recovered as `Modifiers::default_flags`.
* Far CALL and JMP select `CallFar` and `JmpFar` with the offset width.
* 16-bit string instructions with 67h request `ADDRESS_OVERRIDE`, and `PUSH imm32` with 66h requests `STACK32`.
* `Modifiers::EVEX` now applies to every promoted APX operation, including RORX. See [SCALAR-SELECT.md](SCALAR-SELECT.md#alternate-immediate-and-shift-encodings).

## Added in this pass

* The eight APX-promoted AMX-TRANSPOSE pair loads `T2RPNTLVWZ0`, `T2RPNTLVWZ0T1`, `T2RPNTLVWZ1`, `T2RPNTLVWZ1T1` and their `RS`/`RST1` variants in EVEX map 2 (6E, 6F) and map 5 (F8, F9) now decode, encode and assemble like the other promoted tile loads. LLVM assembles all 7,680 address combinations of the promoted tile matrix identically. XED's kit predates them. See [AMX](AMX.md).
* LLVM 21's `VCVTTPD2[U]DQSZ256rrb` and `VCVTTPD2[U]QQSZ256rrb` records use EVEX.U=0 for YMM with SAE, as the earlier `VCVTTPS2[U]QQS` controls do. Default decoding keeps all six mnemonics structurally, unavailable with an invalid-operand diagnostic. See [structural YMM conversions](AVX-CENSUS.md#structural-ymm-conversions).

## Not built and out of scope

Some records have no representative encoding from this procedure. Their forms are covered by the XED inventory and the iced fixtures.

| Records | Reason |
|---|---|
| 16 records in long mode and 17 in each legacy mode | 14 or 15 branches and the `RET` forms with variable operands. A relative target is a fixup in `--show-encoding`. |
| 22, 36 and 50 records in 64-, 32- and 16-bit mode | The assembler selects another record for the same text, for example the ModRM form of `MOV` for an absolute address, or another stack width. This includes the 19 AVX-512 `VMOVDQA64` and `VMOVDQU64` `_REV` forms and `VMOV64toPQIZrm` in each legacy mode, where LLVM's disassembler reads the derived W1 bytes as the W0 record (`llvm-evex-w-ignored`). |
| 2, 10 and 12 rejected | Prefix records that the assembler rejects alone and `BSWAP16r_BAD`. |
| 1, 3 and 382 split | LLVM disassembles its own bytes as two instructions. In 16-bit mode these are mostly SSE forms with a mandatory 66, which LLVM's 16-bit disassembler reads as a separate operand-size prefix, and XOP forms with an imm32, which it reads with a 16-bit immediate. The client still compares 384 of them with XED. All agree with Varcha and encode to the same instruction, 380 of them byte for byte. |

## Remaining differences

The `llvm-mc` rows of [DIFFERENCES.psv](DIFFERENCES.psv) record each reviewed category with an example and evidence. Three are listing conventions: predicate pseudo-ops, the omitted count 1 of shifts and the XCHG accumulator order. Four concern implicit operands: XMM0 of the SSE4.1 blends, ST(0) of one-register x87 compares, the MASKMOV destination and the XLAT table. Two repeat Varcha's reviewed XED choices for selector register widths and the INVLPG width. In eight LLVM disagrees with Intel's documents and with XED, which both agree with Varcha: LLVM's 16- and 32-bit handling of EVEX.W in two directions, the missing `NoCD8` on `SETCCm_EVEX`, the operand order of the URDMSR register form, the AVX10.2 VMOVD/VMOVW store operands and width, the MOVSXD word source and the shadow-stack and BOUND memory widths. Standalone prefix records are out of scope. LLVM also spells some legacy mnemonics differently, such as `fcompi`, `pushfq` or `movabs`. The client compares them through a fixed table.

## Newer LLVM records

The local `llvm-project` checkout at `4f3eb803` (June 2026) cannot be read by the 21.1.0 TableGen because `Target.td` sorts `Implies` with `!sort`. Replacing that one expression by the unsorted list dumps its records. Compared with 21.1.0 they keep 20,662 disassembler records. The 457 new names and 472 removed names are almost entirely renames, such as the AVX10.2 VNNI `VPDPB*Z*m` records that became `rm`. The real changes are the removal of the 36 AMX-TRANSPOSE records and new `IBHF`, `PCMPESTRIQ`, `PCMPESTRMQ`, `VPCMPESTRIQ` and `VPCMPESTRMQ` records, which Varcha already decodes. The 21.1.0 `llvm-mc` cannot assemble the renamed records, so the inventory above uses 21.1.0.

## LLVM 23.1.5 inventory on rustbox, 20 December 2026

With `llvm-tblgen` and `llvm-mc` from `LLVM-23.1.5-Linux-X64` and `llvmorg-23.1.5` TableGen sources dumped to `x86-llvm23.json` (SHA-256 `8a32be567c607b4f6533b35faa325aef59a029e835520d658d393e1a7272e84f`), `tools/llvm_x86_inventory.py` with XED `65b44abb` (`v2026.11.29`) produced `inventory-23.1.5.tsv` (56,945 lines, SHA-256 `b1828104648f173094bea325346ddf709ed81aa8e33f893d46055c59b3236076`).

Comparing non-pseudo, non-codegen-only, non-asm-parser-only `Instruction` records between `21.1.0` (`x86-llvm21.json`, SHA-256 `a8d1d6b7fd81c55fe7a744e802453e302c731eccd59f0f66530885ba1009f1c2`, 20,213 records) and `23.1.5` (20,251 records) yields 19,740 common, 511 added and 473 removed. Aside from renames (432 `VPDP*` VNNI records, 12 `TCVTROW*`/`TILEMOVROW`, 4 `AESKEYGENASSIST`/`VAESKEYGENASSIST`) and the removal of 36 `AMX-TRANSPOSE` records, the additions are `IBHF`, `PCMPESTRIQ`/`PCMPESTRMQ`/`VPCMPESTRIQ`/`VPCMPESTRMQ`, `VBITREVB` (18 records), `VBMACOR16X16X16` (18 records) and `VBMACXOR16X16X16` (18 records).

Running `check_llvm_x86 --llvm23` finds **zero product bugs** and **zero unexplained rows** across all three modes (including all 1,914 APX, 40 AMX, 2,320/2,272 AVX10.2 and 12,381/12,298 AVX-512 rows, plus 100% agreement with XED on every row XED decodes: 0 unexplained). All three differences from `21.1.0` are LLVM `23.1.5` deviations where Intel's published specification and XED agree with Varcha:

* **`llvm-vbmac-mask-broadcast` (28 per mode, 84 total):** `X86InstrAVX512.td:13839-13853` instantiates `VBMACORZ*` and `VBMACXORZ*` via `VNNI_rmb`, wrongly permitting `EVEX.b` broadcast (`{1to16}`/`{1to32}`) and `k`/`z` write-masking. ACE v2 / AVX10.3 v0.9.2.4 §§6.1.1–6.1.2 and §6.2.1 explicitly forbid both (class `E4NF`), and XED `65b44abb` rejects all 84 encodings. The 12 unmasked non-broadcast `VBMAC*` rows decode, encode, assemble and match XED directly.
* **`vbitrevb` spelling (18 per mode, 54 total):** `X86InstrAVX512.td:13831` spells `EVEX.NP.MAP6.W0 81` as `vbitrevb`. ACE v2 / AVX10.3 §§6.1.3 and 6.2.1 and XED `65b44abb` name it `VBITREV`.
* **`pcmpestriq`/`pcmpestrmq`/`vpcmpestriq`/`vpcmpestrmq` spelling (8 rows, 64-bit mode):** `X86InstrSSE.td:6751-6754` uses a `q` suffix for the `W=1` forms. XED `65b44abb` and Varcha spell them `pcmpestri64`/`pcmpestrm64`/`vpcmpestri64`/`vpcmpestrm64`.

The `DIFFERENCES.psv` counts remain pinned to `21.1.0` (`inventory.tsv`); `check_llvm_x86` passes with 0 unexplained rows on both `21.1.0` (default) and `23.1.5` (`--llvm23`).

## Limits

One encoding per record and mode exercises one register and addressing choice, plus a high-register variant where the assembler accepts it. It does not exhaust operand combinations, prefixes or reserved fields. LLVM's records are a second opinion, not an architectural reference. Where LLVM, XED and Intel's documents disagree, the ledger cites the document.
