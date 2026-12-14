# A64 system registers

`system::Register` represents the 16 selector bits op0, op1, CRn, CRm and op2. `from_id` accepts 0x8000 through 0xffff. `new` packs the five fields. MRS and MSR use a 64-bit transfer even when the underlying register has fewer significant bits. MRRS and MSRR use a pair of registers and have a smaller set of names.

| Access | Symbolic encodings | Rust query |
|---|---:|---|
| MRS | 1,501 | `reg.name(true)` |
| MSR register | 1,248 | `reg.name(false)` |
| MRRS | 10 | `reg.pair_name()` |
| MSRR | 10 | `reg.pair_name()` |

The four sets share **1,511** selectors. For example, 0x9828 names `dbgdtrrx_el0` on read and `dbgdtrtx_el0` on write. `Register::from_name(profile, read, name)` resolves symbolic names, ignoring ASCII case. Numeric names can always be constructed from the fields. `name_for(profile, read)` and reverse lookup include [Apple names](README.md#apple-a64-vendor-profile) when selected. Standard architectural names, including SME, are visible on all A64 profiles. A symbolic name describes an encoding. Execution permissions, feature availability, banking and register contents depend on the machine.

The printer falls back to numeric fields for unknown selectors, missing directions and transfers without an assigned pair name. Alias-free formatting always prints the numeric form. For a numbered register whose bank depends on a separate selector, the name reflects only the index bits present in the instruction. A high bank number cannot be recovered from the word alone.

Two reads have implicit flag effects even when the destination is XZR. [RNDR](https://df.lth.se/~getz/ARM/SysReg/AArch64-rndr.html) and [RNDRRS](https://df.lth.se/~getz/ARM/SysReg/AArch64-rndrrs.html) clear N, C and V on completion. Z reports failure. Neither form reads the previous flags. The corresponding numeric MSR encodings have no such effect.

## Independent comparison

The [checker](../../tools/check_arm_system.py) uses the [pinned Arm release](INVENTORY.md) and LLVM 23.1.5. Run it with the matching installed wheel.

```text
python -I tools/check_arm_system.py ../fARM64/refs /path/to/llc
```

The external `Registers.json` SHA-256 after LF normalization is `27510f6db0e9df5d42e110116f0a283dbd8d332364c97c428a6eec5935f35a79`. The checker reads the encoding fields of scalar accessors and expands the index slices in array accessors. It collapses repeated entries for the same mnemonic, direction and bits. Of the 2,769 named accesses, 448 correspond to two possible array indices and 256 correspond to four.

The installed wheel must report exactly the expected read, write and pair names over all 32,768 fields. The check looks up every assigned name in uppercase, decodes a representative word, verifies both renderings, and compares exact replay and checked construction. LLVM assembles all 2,769 numeric forms and 2,737 named forms. For all 5,506 comparisons the checker requires the correct bytes and LLVM's expected spelling.

- LLVM 23.1.5 lacks the 32 TPMIN and TPMAX spellings in this Arm release. The checker verifies the numeric word against LLVM's TPCR0 or TPCR1 spelling for the first index and its numeric spelling for the second index.
- LLVM prints TRCEXTINSELR for Arm's TRCEXTINSELR0. LLVM accepts both names.

The [offline tests](tests/system_registers.rs) cover direction changes, register index boundaries, pair forms, flag behavior and counts. A [separate LLVM 21 check](tests/extension_inventory.rs) covers the generic field encodings of SYS, SYSL, MRS and MSR. No register is read from the test host.
