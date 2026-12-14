# x86 block relocation

The default `Widen` policy keeps the requested branch width until a transfer needs a wider form. `Exact` forbids that promotion. `Direct` permits direct sequences and `Indirect` also permits x86-64 transfers through a readable inline pointer.

## Relaxation

Choose `Relax`, `RelaxDirect` or `RelaxIndirect` for the corresponding policy with an initial shortening pass. The API accepts the same blocks, explicit references and external symbols. The change is local to this layout. The source instruction retains its original byte span.

- Direct JMP, Jcc, Knights Corner JKcc and XBEGIN try a shorter displacement. The original form must be recoverable by promotion. Operand-size overrides on short branches preserve their IP arithmetic. A CALL retains its return-address width.
- Scalar PC-relative MOV and LEA in long mode, including those with an address-size override, first try signed RIP-relative addressing. The alternative uses `67` and a 32-bit EIP-relative address. The final target must fit in the low 4 GiB for this alternative. REX is still allowed. Segment overrides, implicit addresses and arbitrary memory operations are outside this rule. The original absolute target is retained unless a reference explicitly binds that operand to a label.
- Layout recalculates addresses, labels, widths and alignment each pass. It widens a candidate only after preceding sizes have settled. The result is a valid layout with no global minimum-size guarantee. The mapping's `widened` field describes promotion from the initial candidate. Compare `source_len` and the final length for net size changes.
- In 16-, 32- and 64-bit modes, `Direct` and `Indirect` support [LOOP, LOOPE, LOOPNE](https://www.felixcloutier.com/x86/loop:loopcc) and the JCXZ family. The original predicate runs once, with its counter width preserved. Fallthrough skips the transfer. The last jump uses the native displacement width for the mode. Only that transfer binds the user's label. The x86-64 indirect case binds the address literal instead. The direct rule excludes operand-size overrides that change IP arithmetic.

The [Rust tests](../../crates/disasm/tests/x86_relax.rs) cover wrapped IP, address-size prefixes, symbol fields, capacity and alignment. The [binding tests](../../bindings/python/tests/test_relax.py) include a masked Knights Corner branch. A native instruction view can omit the display name. Predicate inversion therefore uses the checked form ID.

## Pinned comparison

[The checker](../../tools/check_x86_blocks.py) verifies the digest of the 19 [iced test files](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/block_enc/tests) with line endings normalized to LF. It reads literal fixture data and runs the installed Python and native libraries. It never executes a machine-code sample.

```sh
python tools/check_x86_blocks.py ../iced/src/rust/iced-x86/src/block_enc/tests
```

| Test group | Declarations | Result |
|---|---:|---|
| Matching layouts | 116 | Identical output bytes and instruction offsets. The one fixture with four memory references into the moved block uses explicit labels. |
| Pointer placement | 7 | All 47 indirect transfers select the same targets. iced uses an aligned pool. Varcha places a pointer after each transfer, with the corresponding skip on a conditional fallthrough or a call return. |
| Truncated IP | 4 | `Range` after the reference bytes resolve to the wrong address under the chosen IP width. |
| API behavior | 10 | Empty blocks, default policy, result metadata, invalid modes, data and constructed PC-relative memory. |

The 127 data fixtures contain 2,224 input instructions. Across the 123 successful layouts the checker verifies 2,092 source mappings, 2,240 emitted parts, 1,045 relative address fields and 47 absolute pointer fields. For the 24 direct sequences and 47 indirect ones, iced marks the original offset with `u32::MAX`. Varcha preserves every part and address field. For all 2,259 immediate and displacement fields the checker verifies span bounds by decoding the final instruction. That last check is internal consistency. The independent expected bytes, offsets and pool addresses come from the fixtures.

**Pointer placement.** The checker follows each pointer in both layouts, verifies the condition or counter prefix, the local skip and the direct or indirect transfer kind, and compares each unaffected instruction at its respective mapped offset. On expanded calls the pushed return address points at a short jump over the pointer. Code observing the pushed address can distinguish the layouts. The user must authorize indirect transfers through the policy.

**Truncated IP.** The `jcc_short_fwd_os` and `jcc_short_bwd_os` fixtures in 32-bit mode and in the AMD 64-bit profile each use 16 operand-size-prefixed conditional jumps. The source block starts at `0x8000`. The new bases are `0x80000000` and `0x8000000000000000`. A smaller example is `66 70 00 90`. The branch targets the NOP at offset 3 before movement. At the new base the same branch would reach address 3, outside the moved block. The [16-bit operand-size rule](https://www.felixcloutier.com/x86/jcc) and the [AMD branch profile](README.md#legacy-selections-and-branches) explain the truncation. The checker decodes every reference branch at its new IP and computes the truncated target independently. Varcha refuses to silently truncate the resolved destination. A caller intending a different IP width can explicitly select a new branch.

**API cases.** Varcha validates bitness on the instruction profile before assembly. The four invalid-bitness tests therefore exercise profile rejection. The default policy refuses out-of-range direct transfers that require an inline pointer. The checker retries with explicit indirect permission. The native layout reports records together for an installed Python client, independent of iced's separate metadata request flags.
