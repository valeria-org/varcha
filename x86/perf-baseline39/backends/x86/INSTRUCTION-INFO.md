# Whole-corpus x86 instruction effects

[`check_info`](examples/check_info.rs) reads the three [pinned iced InstructionInfo files](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/InstructionInfo) as text. It checks Varcha's architectural flag summary and explicit operand accesses with no reference decoder linked. It never executes a sample. Run from the repository root with a local copy of the fixtures.

```sh
cargo run --frozen -p varcha-x86 --example check_info -- ../iced/src/UnitTests/Intel/InstructionInfo
cargo test --frozen -p varcha-x86 --all-features --test info
```

Append `--details` to the first command for every documented difference with the source line, original masks and expected result. The checker shares [input and profile parsing](examples/check_decoder/fixture.rs) with the decoder example. Its totals include the overlapping family-specific checks in the other example.

| Mode | Rows | Direct matches | Documented differences | Outside comparison |
| --- | ---: | ---: | ---: | ---: |
| 16 | 356 | 292 | 64 | 0 |
| 32 | 974 | 910 | 64 | 0 |
| 64 | 11,143 | 10,948 | 189 | 6 |
| **Total** | **12,473** | **12,150** | **317** | **6** |

For all 12,467 compared rows the checker verifies the complete input length, normalized mnemonic, availability, operand count and all `Effects` fields. It compares both the decoded result and the results of `analyze` and `flags` on those operands. Three invalid-address-size MONTMUL fixtures marked `NoInvalidCheck` are structurally decoded and must remain unavailable. Their nominal access masks are still checked. For `Popw_CS` it verifies that 0F alone is truncated in the normal profile, then checks the 16-bit CS write with the [early POP_CS dialect](EARLY.md). The six excluded rows consist of five data pseudo-operations and an invalid control that must report `Invalid`.

## Reading the masks

The same command independently checks [register and memory uses and stack adjustments](USAGE.md) on every admitted row. Those results have their own totals. They include implicit dependencies that cannot be expressed as operand-index masks.

The RFLAGS comparison uses CF, PF, AF, ZF, SF, IF, DF, OF and AC. x87 condition bits C0–C3 and the user-interrupt flag belong to other state. A read or write bit indexes the explicit operand, including a possible access on a conditional path. The checker maps iced's `cr` and `cw` to possible reads and writes and `rcw` to both. A memory address alone (`nma`) does not imply a data transfer. Implicit register lists, VM stack depths, memory aliasing, privilege checks and CPU-specific values of undefined flags are separate questions. See [the measured flag evidence](FLAGS.md).

* [LEA](https://www.felixcloutier.com/x86/lea) does not read memory. The source retains its base, index, scale, displacement or PC-relative target so clients can track address dependencies directly.
* A register [XOR](https://www.felixcloutier.com/x86/xor) or [integer subtraction](https://www.felixcloutier.com/x86/sub) with identical inputs has no data dependency on those inputs. This includes packed integer saturating subtract. A merging EVEX mask still needs the old destination. The write covers the selected register width. The rule excludes different partial registers, memory inputs and floating-point subtraction.
* [PUSHF](https://www.felixcloutier.com/x86/pushf:pushfd:pushfq) reads AC and [POPF](https://www.felixcloutier.com/x86/popf:popfd:popfq) can update it on the 32- and 64-bit forms. AC lies above the 16-bit image. POPF may retain IF according to privilege and IOPL, as reflected by `flags().may_preserve`.
* The 230 string rows also check the source and destination index registers, address width and repeat counter. A repeated comparison with zero iterations can preserve the incoming status flags. On 48 F2-prefixed non-comparison rows iced lists a counter while Varcha retains `Repeat::UnspecifiedF2` and leaves the count unspecified. This separate counter check does not alter the explicit masks for an active iteration.
* The 182 x87 TOP records check increments, conditional pushes, reset and restore. For 22 fused waiting forms the checker first consumes WAIT with no flag changes, then checks the corresponding non-waiting operation.

## Differences asserted individually

| Rows | Reason |
| ---: | --- |
| 192 | [CMOVcc](https://www.felixcloutier.com/x86/cmovcc) retains the prior destination on the untaken path. Varcha includes that dependency when iced reports a conditional write alone. |
| 8 | FCMOVcc retains the previous ST(0) on the untaken path. |
| 76 | With unknown CL, Varcha exposes the union of possible flag effects. For each row the checker verifies this union against all 256 known CL values, including conditional preservation at zero. |
| 16 | [SAR by one](https://www.felixcloutier.com/x86/sal:sar:shl:shr) clears OF. The fixture marks it variable-written. |
| 12 | For SHL, SAL or SHR at the 8- or 16-bit operand width, CF is undefined. The fixture marks it written. |
| 6 | [Knights Corner](KNC.md) LZCNT, TZCNT and TZCNTI clear PF, AF, SF and OF. |
| 6 | The [unmasked Knights Corner carry and borrow outputs](KNC.md) overwrite the old mask value. |
| 1 | [Immediate INSERTQ](SIMD0F.md) retains the unselected bits of the destination. |

The checker asserts the fixture classifications before adjusting individual masks. A new discrepancy fails the comparison. The unknown-count checks cover 19,456 CL-specific summaries. [RCL and RCR](https://www.felixcloutier.com/x86/rcl:rcr:rol:ror) reduce an 8- or 16-bit carry rotation modulo 9 or 17. An effective zero preserves the flags. For a nonzero rotation only a masked count of one defines OF, even if a larger count also rotates the data by one position. The [double-shift](https://www.felixcloutier.com/x86/shld) checks include the undefined status flags possible above the operand width.

The pinned input has no APX rows. [Separate regression tests](tests/info.rs) compare 12 LLVM MC 21.1 APX encodings to their equivalent non-APX forms, including all CL values. They check NDD and NF, operand edits, masked merges, partial-register distinctions and floating-point controls separately. These comparisons do not contribute to the iced totals.
