# Named A64 system operations

The `system::operations()` iterator covers the assigned operations of SYS, SYSL and SYSP in Arm AARCHMRS 2026-03_rel build 751. The 23 alias families have **444 distinct selectors**, including 168 with the NXS suffix. The other 269 A64 alias records have a [separate inventory](A64-ALIASES.md).

The operation key is the instruction word with the five Rt bits cleared. It includes the parent instruction and op1, CRn, CRm and op2. `Operation::from_code` takes this key. An instruction keeps its base form ID in `code` and the full selector in its operands. `Operation::of` reads the current operands. Changing an operand can change the alias without changing the base form ID.

| `Arguments` | Selectors | Rt for checked construction |
|---|---:|---|
| Omitted | 72 | 31 |
| Source | 248 | 0 through 31 |
| Destination | 4 | 0 through 31 |
| Pair | 120 | Even register through 30, or 31 for the zero-register spelling |

Use `op.assemble(profile, ip, rt)` to build a named operation. TLBIP requires `ext::SYSINSTR128`. The printed keyword is `option()` followed by `nxs` when `nxs()` is true. Some names have an empty option. Numeric formatting preserves unknown selectors and noncanonical values of Rt that would disappear in a register-free spelling. Turning aliases off requests the parent syntax. Assignment of a name alone makes no assertion about execution at a given exception level or on a particular processor.

## Independent comparison

Use an installed wheel, LLVM 23.1.5 and a directory with Arm's `Instructions.json` and `Registers.json`. The [checker](../../tools/check_arm_system.py) pins both input digests, reads all 23 parent-child relationships and obtains the selector fields and spellings separately from the accessors. Run from the repository root.

```text
python -I tools/check_arm_system.py ../fARM64/refs /path/to/llc
```

The comparison checks the full selector set for equality. It uses Rt 31 for register-free instructions and registers 4, 30 and 31 elsewhere. Each of the 1,188 words must agree across decoding, typed alias construction and base-form construction on operands, effects and bytes. LLVM checks the preferred spelling and reassembles both views for **2,376** byte comparisons. The [Rust tests](tests/system_operations.rs) also check odd pairs, stray register bits, reserved fields and unavailable profiles. No sample is executed.
