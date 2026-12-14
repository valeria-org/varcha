# A64 grouped vector transfers

Use [`sme::transfer`](src/sme/transfer.rs) to construct LD1, ST1, LDNT1 and STNT1 operations on groups of two or four Z registers. The B, H, W and D suffixes select 8, 16, 32 and 64 bits per element. Memory is contiguous in all cases. The stride selects which Z registers supply or receive consecutive vectors.

For example, `0xa0020420` and `0xa1020420` both have mnemonic LD1B and the canonical operands Z0, PN9, [X1, X2]. The first loads Z0 and Z1, the second loads Z0 and Z8. Specify the count, register stride and address mode to choose the exact encoding. The general mnemonic selector cannot infer this arrangement.

```rust
use varcha_arm::{
    A64, SME2, SP,
    sme::{self, transfer::{Address, Transfer}},
};
use varcha_core::{Error, Result};

fn example() -> Result<()> {
    let p = A64.with_options(SME2);
    let load = Transfer::select("ld1b", 2, 8, Address::Index).ok_or(Error::Operand)?;
    let address = load.memory(33, Some(34), 0)?; // X1 + X2
    let i = load.build(p, 0x1000, 0, 9, address)?; // Z0, Z8 and PN9/Z
    assert_eq!(sme::info(&i).unwrap().vector_written, 0x101);

    let store = Transfer::select("stnt1d", 4, 1, Address::Scaled).ok_or(Error::Operand)?;
    let address = store.memory(SP, None, -32)?;
    let j = store.build(p, 0x1004, 28, 15, address)?; // Z28 through Z31
    assert_eq!(sme::info(&j).unwrap().vector_read, 0xf000_0000);
    Ok(())
}
```

With the `asm` feature, `Transfer::build` accepts a Z register number, PN number 8 through 15 and checked memory. The loads zero inactive lanes. Stores skip inactive elements. `Transfer::memory` takes the base and index as register IDs and requires `encode`, which `asm` enables. X0 through X30 have IDs 32 through 62. Use `SP` only for the base and `XZR` only for an explicit zero index.

| Z count | Register stride | Legal starting Z numbers | MUL VL displacement |
|---:|---:|---|---|
| 2 | 1 | Even, 0 through 30 | −16 to 14 by 2 |
| 2 | 8 | 0–7 or 16–23 | −16 to 14 by 2 |
| 4 | 1 | Multiples of 4, 0 through 28 | −32 to 28 by 4 |
| 4 | 4 | 0–3 or 16–19 | −32 to 28 by 4 |

- `Address::Index` uses an X register scaled by the element width in bytes and zero displacement. [Consecutive LD1B](https://www.scs.stanford.edu/~zyedidia/arm64/ld1b_mz_p_br.html) and [strided LD1B](https://www.scs.stanford.edu/~zyedidia/arm64/ld1b_mzx_p_br.html) describe the two layouts.
- `Address::Scaled` takes no index. Supply the printed signed vector multiplier. The encoded field is that multiplier divided by the group count. See [consecutive STNT1D](https://www.scs.stanford.edu/~zyedidia/arm64/stnt1d_mz_p_bi.html) and [strided STNT1D](https://www.scs.stanford.edu/~zyedidia/arm64/stnt1d_mzx_p_bi.html).

All forms support SME2 with streaming mode active. Consecutive groups also support the ordinary SVE2.1 path. See [shared instructions](README.md) for profile availability and runtime state. `sme::info` reports the selected feature path, required state, register masks, memory element width and group count. `transfer_bytes` is the maximum footprint before predicate filtering. For the displacement in bytes use `byte_offset` with the applicable VL or SVL in bits.

## Discovery and checks

Enumerate `sme::transfer::forms()` for all 128 forms. `Transfer::example()` uses Z0, PN8 and X0 under SME2. `Transfer::of` recovers the form from a decoded instruction, including an unavailable one. `Transfer::from_code` expects the normalized form ID, with all operand bits clear. Pass `transfer.op()` to `sme::assemble` for direct use of the canonical operands.

The [tests](tests/sme_transfer.rs) include eight LLVM MC encodings, the legal first-register and predicate ranges, disabled profile checks and invalid address roles. The independent check uses the [typed inventory prerequisites](TYPED.md). It derives each group shape from an Arm AARCHMRS 2026-03 build 751 record name and the operands from the LLVM-checked word before constructing the instruction. All 1,536 words across 128 records and 128 IDs must assemble exactly under SME2. The check also requires all 768 consecutive cases to assemble under SVE2.1 alone and all 768 strided cases to reject that profile.

```sh
cargo test --frozen -p varcha-arm --no-default-features --features asm --test sme_transfer
cargo test --frozen -p varcha-arm --no-default-features --features asm --test sme_transfer -- llvm_arm23_a64_profiles_group_transfers --ignored --exact
```
