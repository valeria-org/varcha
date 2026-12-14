# A64 alias inventory outside the system-instruction families

Arm AARCHMRS 2026-03_rel build 751 contains 292 A64 `InstructionAlias` children. The [independent comparison](../../tools/check_a64_aliases.py) covers 269 of them, attached to 237 parent instruction records. The remaining 23 children belong to SYS, SYSL and SYSP at positions 119–141 in the pinned file. This check keeps those separate. It counts child records in one-based traversal order. Different widths and arrangements can share an alias mnemonic.

| Positions | Group | Alias children | Preferred on sample | Assembly only |
|---|---|---:|---:|---:|
| 1–33 | SVE vector and predicate operations | 33 | 20 | 13 |
| 34–63 | SME matrix moves | 30 | 30 | 0 |
| 64–106 | Immediate arithmetic, logical, bitfield and extraction | 43 | 43 | 0 |
| 107–114 | Byte and halfword compare branches | 8 | 0 | 8 |
| 115–118 | Barriers and streaming state | 4 | 4 | 0 |
| 142–157 | Word and doubleword compare branches | 16 | 0 | 16 |
| 158–169 | Unprivileged atomic stores | 12 | 12 | 0 |
| 170–233 | LSE atomic stores | 64 | 64 | 0 |
| 234–283 | Scalar register operations | 50 | 49 | 1 |
| 284–292 | Advanced SIMD copies, logic and widening | 9 | 9 | 0 |
| **Total** | | **269** | **231** | **38** |

Each sample starts with a handwritten assembly spelling. LLVM MC 21.1.0 assembles it with `-triple=aarch64 -mattr=+all`. The checker verifies the parent bit diagram, evaluates the alias condition and preference for that word, then checks availability, length, exact replay, encoding and both Varcha renderings. It checks the original operand indices on tokens in both modes. The expression reader supports only the conditions in this pinned set. The move-wide and SVE mask preference helpers accept only the specific sample bit masks and reject other inputs.

The 269 words are distinct. All 231 preferred examples print the alias. The other 38 have constant-false preference in the Arm data. For example, `cbge x1, #7, #8` assembles as a `cbgt` with the comparison threshold reduced by one. The alias-free view uses the parent mnemonic in all 269 cases. LLVM reassembled both views of each word at address zero to the original four bytes, for 538 comparisons. The check uses LLVM as its text assembler. Varcha's Rust API builds typed instructions.

LLVM's default disassembly matched 252 preferred outputs after whitespace, integer radix, comments and branch target syntax were normalized. The checker verifies the other 17 readings individually.

* Rows 87 and 102 use BFC where LLVM uses BFI with a zero-register source.
* Rows 158–169 use STTADD, STTCLR or STTSET, including release variants. LLVM prints the LDT operation with a zero destination.
* Row 242 uses CMPP where LLVM prints SUBPS with XZR.
* Rows 291 and 292 use SXTL and UXTL where LLVM prints SSHLL and USHLL with shift zero.

The [widening tests](tests/alias_widening.rs) cover all 12,288 zero-shift words, including SXTL2 and UXTL2. The alias condition requires `immb == 000` and the preference requires exactly one bit set in `immh`. These conditions select a decoded shift of zero. The test also checks 212 nonzero shifts using one register pair. This catches changes that would omit a shift of 8, 16 or 24. Both destination and source retain their original operand links. The explicit view also exposes the shift at operand 2. Form ID, effects and operands remain those of the shift. LLVM independently verifies the explicit disassembly and reassembles both views for all 12,500 words. This set overlaps the two widening witnesses above.

## Reproducing the checks

Use a matching Varcha Python installation, LLVM MC 21.1.0 and the pinned Arm `Instructions.json`. The SHA-256 after LF normalization is `d4664a2ee00f684dcedee32e30b9891bc8fd962a03ca25d2498dd307a704cbe6`. Run from the repository root. Add `--details` to print the position, parent, alias operation ID, bytes, input, preferred, explicit and LLVM spellings.

```text
python -I tools/check_a64_aliases.py ../fARM64/refs/Instructions.json
cargo test --frozen -p varcha-arm --all-features --test alias_widening --test aliases -- --include-ignored
```

These checks use public architecture data and static assembler tools only. They sample one operand assignment per child plus the widening sweep. They do not measure feature availability on a processor or cover all operand choices for every alias.
