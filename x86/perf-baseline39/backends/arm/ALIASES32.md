# A-profile A32 and T32 aliases

The [independent checker](../../tools/check_a32_aliases.py) covers every A32 and T32 `Instruction.InstructionAlias` child in Arm's [AARCHMRS](https://developer.arm.com/Architectures/A-Profile%20Architecture#Downloads) 2026-03_rel build 751. It uses the [same input digest and profiles](INVENTORY.md) as the instruction census. Aliases share encodings with their parents. They do not increase the count of distinct operations.

Use the matching installed Varcha wheel and LLVM MC 21.1.0 on PATH. The comparison is static. No instruction in the corpus is executed.

```sh
python tools/check_a32_aliases.py /path/to/Instructions.json --details
cargo test --frozen -p varcha-arm --all-features --test aliases32
```

## Denominators

| State | Alias records | Distinct words | Direct alias assembly | LLVM rejects alias | LLVM selects different word | Exact default reassembly | Exact explicit reassembly |
|---|---:|---:|---:|---:|---:|---:|---:|
| A32 | 95 | 87 | 77 | 18 | 0 | 95 | 95 |
| T32 | 224 | 198 | 204 | 16 | 4 | 223 | 223 |

The checker pairs each pinned child with a handwritten instruction example. It checks the alias mnemonic, parent bit diagram, alias condition and preferred-disassembly predicate against the fields of the actual LLVM word. All conditional preference predicates are exercised with a true witness. The small predicate interpreter accepts only the operations in this census. Its modified-immediate expressions require unrotated values through 255. No tables or sources are generated for the implementation.

Each word must disassemble in LLVM with no diagnostic and reproduce its bytes. Varcha must decode the entire instruction as available, replay and encode identical bytes in both byte orders, and print the same text across byte orders. The 33 T32 cases inside IT use an actual preceding `it eq`. The two text columns compare both Varcha views with the LLVM assembler in little-endian mode. They differ on 117 records. The test checks token ranges and operand links. For absolute addresses it renders a real local symbol, assembles it at the indicated address and verifies the ELF text bytes and absence of relocations. This applies to 20 default and three explicit outputs. A numeric address in disassembly denotes an absolute target, while LLVM numeric assembly operands can denote a byte displacement.

Use `--details` for one row per child with its ordinal, parent, alias, word, preference category, assembler result, requested spelling, LLVM disassembly and Varcha's two views. The ordinal is zero-based within each state. A match establishes a case for that spelling and condition. The census does not exhaust operand values, encodings, aliases from other sources, architectural state or assembler dialects.

## Why an alias can have another spelling

* Of 319 examples, 130 have a constant false preference predicate. These are alternate syntaxes. For example, reversed vector comparisons use exchanged sources, immediate logic may complement the constant, and `vext` scales by the printed element size.
* The remaining 189 include 180 with the requested leading mnemonic, six overlapping `MOV{S}` cases with a more specific shift mnemonic, two address-mode synonyms (`stmea.w` and `ldmfd.w`) and a subtract-zero ADR printed as `subw`. The checker also verifies the base MOV spelling on the six overlaps. Matching a mnemonic alone is insufficient for the reassembly test.
* LLVM rejects 14 NEON examples in **each** state. Ten are zero-count right shifts, including narrowing forms. Their independently assembled equivalents use VORR with equal sources or VMOVN, VQMOVN and VQMOVUN. The other four are immediate VORN with a complemented constant represented by VORR. LLVM accepts the tested VAND aliases directly. A32 STMED, LDMFA, STMFA and LDMED use their DA or IB equivalents. T32 RFEFA uses RFEDB.
* For T32 ADD from PC, STMDB SP! and LDM SP!, LLVM chooses a wide encoding for the requested narrow operation. Thumb SUB from PC with zero selects a different instruction word. The test checks those four exact differences and uses ADR.N, PUSH, POP and SUBW to obtain the intended words.
* **One T32 assembly limitation remains.** In an IT slot the low-register T2 MUL spelling `muleq.w r1, r2, r1` is rejected by LLVM 21. Omitting `.w` produces the 16-bit `51 43` instead of `02 fb 01 f1`. Both Varcha views retain the width whenever either low source aliases the low destination and all registers are low. The checker assembles the wide non-flag-setting form outside IT, disassembles its bytes inside IT and verifies the narrowing of LLVM's own listing. Use binary encoding for this case.

## Alias and editing rules

[Single-register PUSH](https://mikhailarkhipov.github.io/ARM-doc/A32/push_str_i.html) and POP retain the STR or LDR register and memory operands. Only the matching SP writeback mode and displacement use the alias. Editing either changes the displayed form. A32 [STR immediate](https://mikhailarkhipov.github.io/ARM-doc/A32/str_i.html) can store PC, including deprecated `push {pc}`. Moving that instruction is rejected because the value stored depends on its position. The corresponding T32 store is unavailable. A single-bit A32 multiple-transfer register list remains explicit so it cannot silently turn into the single-transfer encoding.

Disable display aliases with Rust `Options::no_aliases` or Python `render(aliases=False)` for the underlying transfer or [shifted MOV](https://mikhailarkhipov.github.io/ARM-doc/A32/mov_r.html). Thumb register shifts with a tied destination and source link both printed registers to the same operand. Explicit integer literals show PC and the signed offset including encoded negative zero. A supplied memory symbol takes precedence. The coprocessor selector, register, memory and option tokens keep their operand links. Two printed coprocessor registers packed into one selector share its slot. The [Rust regressions](tests/aliases32.rs) cover both byte orders, edits, relocation restrictions and symbol resolution.
