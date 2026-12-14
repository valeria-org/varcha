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

The JSON dump has SHA-256 `b9bff4ed…62be2c14a` and the resulting TSV `21e9fbc2…72b16dba57`. `--xed` is optional and uses the [XED adapter](../../tools/xed_inventory.c) with chip `ALL`.

## Method

[The generator](../../tools/llvm_x86_inventory.py) keeps the 20,677 records that are neither pseudo-instructions nor code-generation-only. It writes Intel-syntax candidates from each record's `AsmString` and operand types, with and without the `{evex}`, `{vex}`, `{vex3}`, `{nf}` and `{rex2}` pseudo-prefixes and with low and high registers, and assembles them with `llvm-mc --show-encoding --show-inst`. It keeps the first candidate whose MCInst is the record itself. For records the assembler never selects, such as the `_REV` direction forms, it patches the opcode, ModRM, W, L, pp, b, mask and zeroing fields of an assembled sibling and keeps a candidate only if LLVM's own disassembler decodes the full span as that record. Every kept encoding is then disassembled with `--output-asm-variant=1 --print-imm-hex` to obtain LLVM's listing. Long mode covers all records. The 32-bit pass omits APX, GPR64 operands and legacy REX.W.

[The comparison](../../benchmarks/comparison/src/bin/check_llvm_x86.rs) decodes each encoding with the default profile at IP 0, requires the full span, compares the mnemonic and every operand semantically with LLVM's listing, compares the operands again with XED's listing, encodes the record from its form ID and rebuilds it from its mnemonic through `select` or `select_vector`. Operand comparison uses the same parser and fields as the [XED operand client](XED-INVENTORY.md#operand-level-comparison). Every remaining LLVM difference must belong to an `llvm-mc` category of the [difference ledger](DIFFERENCES.psv) with its exact per-mode count. Every XED difference must belong to an existing `xed-operands` category.

## Results

Counts are LLVM records in each mode. *Decoded* means the full span. *Equal* means every operand, decorator and the mnemonic agree with LLVM's listing directly. *Reviewed* means the remaining difference is a ledger category.

| Group | Mode | Records | Built | Decoded | Available | Equal | Reviewed | Unexplained | XED listing equal or reviewed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| APX | 64 | 1,914 | 1,914 | 1,914 | 1,914 | 1,720 | 194 | 0 | 1,914 of 1,914 |
| AMX | 64 | 65 | 65 | 65 | 65 | 65 | 0 | 0 | 40 of 40 |
| AVX10.2 | 64 | 2,320 | 2,320 | 2,320 | 2,302 | 2,300 | 20 | 0 | 2,302 of 2,302 |
| AVX10.2 | 32 | 2,272 | 2,272 | 2,272 | 2,254 | 2,253 | 19 | 0 | 2,254 of 2,254 |
| AVX-512 | 64 | 12,327 | 12,327 | 12,327 | 12,327 | 12,249 | 78 | 0 | 12,327 of 12,327 |
| AVX-512 | 32 | 12,263 | 12,244 | 12,244 | 12,244 | 12,152 | 92 | 0 | 12,244 of 12,244 |
| VEX | 64 | 1,606 | 1,606 | 1,606 | 1,606 | 1,593 | 13 | 0 | 1,606 of 1,606 |
| XOP | 64 | 202 | 202 | 202 | 202 | 186 | 16 | 0 | 202 of 202 |
| Legacy | 64 | 2,122 | 2,081 | 2,070 | 2,069 | 1,967 | 114 | 0 | 2,069 of 2,069 |

The 32-bit VEX, XOP and legacy rows are 1,557, 176 and 1,853 records. Their results are in the client's output and follow the same pattern. The AVX-512 records divide into F (6,807 in long mode, including 714 VL forms that name only `HasVLX`), BW 1,428, DQ 937, FP16 2,141, CD 114, VBMI 81, VBMI2 354, VNNI 108, BF16 81, IFMA 54, VPOPCNTDQ 54, BITALG 48, GFNI 72, VAES 24, VPCLMULQDQ 6 and VP2INTERSECT 18. LLVM 21 also keeps the Knights Mill 4FMAPS and 4VNNIW records, which are included under F.

XED reads 38,486 of the built encodings. All of them agree with Varcha after XED's reviewed categories, for example 128 writemask operands and 108 implicit ST(0) operands. XED has no listing for the 25 historical AMX-TRANSPOSE encodings, the 36 YMM rounding encodings below and some prefix-only records.

### Encoder and typed assembler

For every available record, encoding from the decoded form ID succeeded. It reproduced LLVM's bytes except for 8 AVX-512 and 2 VEX records in 32-bit mode and 1 legacy record in long mode, which re-encode canonically to shorter equivalent bytes that decode to the same instruction. Rebuilding from the mnemonic through the typed selectors succeeded for every AVX-512, AVX10.2, AMX, VEX and XOP record. It returned the original bytes for 12,224 AVX-512, 2,296 AVX10.2 and 50 AMX records in long mode. The others select an equally valid shorter VEX or legacy encoding.

These are the encoder and assembler gaps found. They are reported for the encoder owner and were not changed here.

* The 46 APX `CCMP` and `CTEST` records cannot be rebuilt through `select`, because `Modifiers` has no default flag value field. `from_code` with the decoded modifiers reproduces all of them.
* A direct far `CALL` or `JMP` with an immediate pointer and the 16-bit memory form `FARCALL16m` fail in `select` with `Operand`. `far_call` and `far_jmp` build them.
* The scalar selector honors an explicit EVEX request only for shifts. A promoted APX form without NDD or NF comes back as its legacy encoding, which is the same instruction but not the same bytes.

## Added in this pass

* The eight APX-promoted AMX-TRANSPOSE pair loads `T2RPNTLVWZ0`, `T2RPNTLVWZ0T1`, `T2RPNTLVWZ1`, `T2RPNTLVWZ1T1` and their `RS`/`RST1` variants in EVEX map 2 (6E, 6F) and map 5 (F8, F9) now decode, encode and assemble like the other promoted tile loads. LLVM assembles all 7,680 address combinations of the promoted tile matrix identically. XED's kit predates them. See [AMX](AMX.md).
* LLVM 21's `VCVTTPD2[U]DQSZ256rrb` and `VCVTTPD2[U]QQSZ256rrb` records use EVEX.U=0 for YMM with SAE, as the earlier `VCVTTPS2[U]QQS` controls do. Default decoding keeps all six mnemonics structurally, unavailable with an invalid-operand diagnostic. See [structural YMM conversions](AVX-CENSUS.md#structural-ymm-conversions).

## Not built and out of scope

Some records have no representative encoding from this procedure. Their forms are covered by the XED inventory and the iced fixtures.

| Records | Reason |
|---|---|
| 14 branches and 2 `RET` forms with variable operands in long mode, 17 in 32-bit mode | A relative target is a fixup in `--show-encoding`. |
| 22 legacy records in long mode and 17 legacy or VEX records in 32-bit mode | The assembler selects another record for the same text, for example the ModRM form of `MOV` for a 16- or 32-bit absolute address, or the 64-bit stack forms. |
| 19 AVX-512 `VMOVDQA64` and `VMOVDQU64` `_REV` forms and `VMOV64toPQIZrm` in 32-bit mode | LLVM's 32-bit disassembler decodes the derived W1 bytes as the W0 record, see `llvm-32bit-evex-w`. |
| 12 rejected and 4 split | Prefix records that the assembler rejects alone, `BSWAP16r_BAD` and records that LLVM disassembles as two instructions. |

## Remaining differences

The `llvm-mc` rows of [DIFFERENCES.psv](DIFFERENCES.psv) record each reviewed category with an example and evidence. Three are listing conventions: predicate pseudo-ops, the omitted count 1 of shifts and the XCHG accumulator order. Four concern implicit operands: XMM0 of the SSE4.1 blends, ST(0) of one-register x87 compares, the MASKMOV destination and the XLAT table. Two repeat Varcha's reviewed XED choices for selector register widths and the INVLPG width. In eight LLVM disagrees with Intel's documents and with XED, which both agree with Varcha: LLVM's 32-bit handling of EVEX.W in two directions, the missing `NoCD8` on `SETCCm_EVEX`, the operand order of the URDMSR register form, the AVX10.2 VMOVD/VMOVW store operands and width, the MOVSXD word source and the shadow-stack and BOUND memory widths. Standalone prefix records are out of scope. LLVM also spells some legacy mnemonics differently, such as `fcompi`, `pushfq` or `movabs`. The client compares them through a fixed table.

## Newer LLVM records

The local `llvm-project` checkout at `4f3eb803` (June 2026) cannot be read by the 21.1.0 TableGen because `Target.td` sorts `Implies` with `!sort`. Replacing that one expression by the unsorted list dumps its records. Compared with 21.1.0 they keep 20,662 disassembler records. The 457 new names and 472 removed names are almost entirely renames, such as the AVX10.2 VNNI `VPDPB*Z*m` records that became `rm`. The real changes are the removal of the 36 AMX-TRANSPOSE records and new `IBHF`, `PCMPESTRIQ`, `PCMPESTRMQ`, `VPCMPESTRIQ` and `VPCMPESTRMQ` records, which Varcha already decodes. The 21.1.0 `llvm-mc` cannot assemble the renamed records, so the inventory above uses 21.1.0.

## Limits

One encoding per record and mode exercises one register and addressing choice, plus a high-register variant where the assembler accepts it. It does not exhaust operand combinations, prefixes or reserved fields. LLVM's records are a second opinion, not an architectural reference. Where LLVM, XED and Intel's documents disagree, the ledger cites the document.
