# Armv8.1-M reductions, lane transfers and sequences

The [MVE catalog](src/mve.rs) exposes 133 [forms in this group](src/mve/reduce.rs). They include the eight single-lane VMOV and three VDUP forms also present in the VFP catalog, with their original form keys and argument order. The other 122 forms extend the decoder. Integer forms require `THUMB.with_options(M_PROFILE | MVE)`. For the eight floating-point extrema, add `FP16`, either `M_FP` or `M_FP64`, and `mve::FLOAT` in `extensions_hi`. On integer MVE the latter forms retain their fields with `available = false`.

| Family | Forms | Legal words checked by LLVM | Constrained words checked locally |
|---|---:|---:|---:|
| VABAV | 6 | 5,376 | 768 |
| VADDV and VADDLV | 16 | 2,304 | 256 |
| Integer minimum and maximum reductions | 18 | 2,016 | 288 |
| Floating-point minimum and maximum number reductions | 8 | 896 | 128 |
| Dual products, including long and rounded high variants | 60 | 107,520 | 12,288 |
| VIDUP, VIWDUP, VDDUP and VDWDUP | 12 | 10,752 | 1,536 |
| Two-lane VMOV | 2 | 6,048 | 2,144 |
| Single-lane VMOV and VDUP | 11 | 9,296 | 1,328 |
| **Total** | **133** | **144,208** | **18,736** |

## Typed operands and register effects

Use `mve::Op::from_code` or `mve::Op::of` and call `Op::assemble` with the incoming Thumb state. Each Q operand is `Reg(160 + q)` with `q` in 0 through 7. A core operand is `Reg(r)` with `r` in 0 through 12 or 14. Checked assembly and encoding reject SP, PC and overlapping core destinations. The raw decoder retains these constrained operands and reports both `available = false` and `mve::info(i).unwrap().constrained`.

- [VABAV](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1018) and the [maximum](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1191) and [minimum](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1202) reductions read and write their scalar accumulator. This includes floating-point extrema, which also use a core register.
- [VADDV and VADDLV](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1038), [dual adds](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1210), [dual subtracts](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1221) and [rounded high variants](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1374) take an even low register followed, on long forms, by an independently chosen odd high register R1 through R11. For example, `vaddlv.s32 r0, r9, q2` uses key `0xee890f00` and operands `[Reg(0), Reg(9), Reg(162)]`. The accumulator read depends on the A field. With A clear the initial result is zero, including in a VPT slot. Register masks describe one instruction from its first beat. Resuming at a later beat can require intermediate results.
- Dual forms accept Qn then Qm, including when X exchanges elements. The corresponding add forms with X clear print LLVM's shorter VMLAV, VMLALV and VRMLALVH names. The high field 111 selects a single result. In the rounded-add space 110 selects extrema. Checked construction cannot reach another form by supplying the wrong high register.
- [VIDUP and VIWDUP](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1150) and [VDDUP and VDWDUP](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1121) accept Qd, even Rn, optional odd Rm and the actual step 1, 2, 4 or 8. For example, `viwdup.u32 q5, r2, r9, #4` uses key `0xee210f60` and operands `[Reg(165), Reg(2), Reg(9), Imm(4)]`. Rn is read and written on every form. Wrapped sequences read Rm. Both values must be multiples of the step and the starting offset must be below the wrap limit. These conditions depend on runtime values and cannot be diagnosed from instruction bytes.
- [Single-lane VMOV](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1232) keeps the lane index last, following the two registers. The [reverse direction](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1247) distinguishes signed and unsigned reads of narrow lanes. The [two-lane forms](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1243) store Q and the lower index once. `vmov r1, r9, q5[2], q5[0]` uses key `0xec000f00` and `[Reg(1), Reg(9), Reg(165), Imm(0)]`. The opposite direction has key `0xec100f00` and places Q and the index first. The index must be 0 or 1. Assembly displays the upper index first. The first core register transfers the lower lane, the second the upper lane. Equal source registers are legal. Writes to selected lanes also read Q for the other lanes.
- VMOV accepts IT and rejects VPT. The reductions, sequences and [VDUP](https://documentation-service.arm.com/static/642174c42c42b25bcaeb08cd#page=1126) accept VPT and reject IT. Predicated sequences and VDUP read the old vector destination for retained lanes. `mve::info` tracks explicit predicate and register effects. It leaves implicit tail predication, floating-point exception details and actual element values to execution models.

## Reproduction

The [test](tests/mve_reduce.rs) enumerates legal and constrained register, element type, accumulator, exchange, lane and step assignments from the Arm DDI 0553B.v diagrams. It covers the canonical fixed values of reserved fields. Its optional [LLVM check](tests/mve_inventory/check.rs) compares little-endian disassembly and reassembles Varcha's text in both byte orders. LLVM MC 21.1 matched the table above. A separate VPSTE check places each of the 123 VPT-compatible forms in both a Then and an Else slot. These 246 additional slots and the group starters are outside the table. The overlapping [VFP checks](tests/vfp_inventory.rs) remain separate.

```text
cargo test --frozen -p varcha-arm --no-default-features --test mve_reduce
cargo test --frozen -p varcha-arm --all-features --test mve_reduce -- --include-ignored
```
