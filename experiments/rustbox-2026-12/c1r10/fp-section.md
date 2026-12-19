
## rustbox, after the tenth decode round, 15 December 2026

The library code is that of `f0b2211`: `main` at `75f4f76`, which merged the tenth x86 decode round on top of the x87 round and the A3 SHLD/SHRD fix, with the tenth round's step 52, which makes the 64 KB length table `SHORT_LENGTHS` a `static`. The harness and probe are those of `862430b`, unchanged since. Host, compiler (rustc 1.100.1) and commands are those of the sections above, run in this tree. To attribute the growth, the same commands ran at the merge of every round since the frozen-tree section that changed product code, each tree exported with `git archive` and built with rustc 1.100.1. At `714eb3d`, the merge that recorded the frozen-tree section, they reproduce its stack table and its code-size tables exactly, but for 8 bytes of read-only data in the probe of both families, which moves by 8 bytes from tree to tree without a code change.

### Record sizes

All sizes match the frozen tree: `x86::Inst` 48 bytes, `x86::CompactInstruction` 48, `arm::Inst` 32, `arm::CompactInstruction` 40, `Instruction` 304, `Mapping` 104.

### Peak stack per call

Bytes below the caller's frame, beyond an empty call (0 bytes). A known 10,000-byte frame measures 10016. Every entry point keeps the frozen tree's peak but two, each 16 bytes deeper:

| Entry point | Frozen tree | Now | Moved by |
|---|---:|---:|---|
| `x86::CompactDecoder::decode` | 1824 | 1840 | +16 in the ninth decode round (`26b0a5c`) |
| `x86::decode` | 2992 | 3008 | +16 in the tenth decode round (`75f4f76`) |
| `x86::CompactDecoder::decode_inst` | 2624 | 2624 | −16 in the ninth round, +16 in the tenth |

The other entry points, from `arm::CompactDecoder::decode_inst` (1,312 bytes) to `x86::op_info_for` (7,792), and whole-stream relocation (5,944 bytes on every stream) are unchanged. Every decode, format, encode and effects call still peaks under 3.5 KiB.

### Code size

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 289,776 | 365,928 | 655,704 |
| x86 decode, format | 492,944 | 435,256 | 928,200 |
| x86 decode, format, encode, info, relocate | 637,200 | 598,880 | 1,236,080 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 357,856 | 116,632 | 474,488 |
| A64 decode, format, encode, info, relocate | 490,480 | 122,520 | 613,000 |
| Both families, everything | 1,096,512 | 717,760 | 1,814,272 |

The baseline probe is unchanged at 246,931 bytes of code and 23,492 of read-only data. The x86 format rows include `InstFormatter::format_bytes`, as the second table of the frozen-tree section does. Growth since the frozen tree, as code + read-only data in bytes, by the merge that caused it:

| Round (merge) | x86 decode | x86 decode, format | x86 everything | A64 everything | Both families |
|---|---:|---:|---:|---:|---:|
| Eighth x86 decode round: length scan (`2862333`) | 0 | 0 | 0 | 0 | 0 |
| Ninth x86 decode round: record fill (`26b0a5c`) | −880 + 16,384 | −1,504 + 16,384 | −1,856 + 24,576 | 0 | −1,408 + 24,576 |
| A1 with the LLVM MC test trees (`6fde1b2`) | 0 | 0 | 0 | 0 | 0 |
| x87 round: x87 heads (`cdc8fa1`) | 560 + 8,192 | 496 + 8,192 | 240 + 16,384 | 0 | 48 + 16,384 |
| A3 SHLD/SHRD zero count (`cd0a254`) | −16 + 0 | −16 + 0 | −16 + 0 | 0 | −16 + 0 |
| Tenth x86 decode round (`75f4f76`) | 2,272 + 65,728 | 1,680 + 131,520 | 1,792 + 197,248 | 0 | 2,016 + 197,248 |
| Step 52: one copy of `SHORT_LENGTHS` (`f0b2211`) | −240 + 0 | −160 − 65,536 | −32 − 131,072 | 0 | −32 − 131,072 |
| Total | 1,696 + 90,304 | 496 + 90,560 | 128 + 107,136 | 0 | 608 + 107,144 |

* `SHORT_LENGTHS` is 65,536 bytes, the length of a one-byte-opcode head by the opcode and the next byte. As a constant it was promoted into each crate whose code inlines the long-mode head: one copy in the decode probe, two with format and three with everything, 197,248 bytes in the largest probe. As a `static` (step 52) it has one copy in every probe. The tenth round's code adds 1.7 to 2.3 KB beside it: the long-mode head with its separate 0F path, and the 16-bit reader's two-prefix path.
* The ninth round's `REG_FIELDS` and `LOW_FIELDS`, 4,096 bytes each, and the x87 round's `X87_HEADS`, 8,192 bytes, are constants too and have one copy per crate that inlines their reader: 16 KB and 8 KB in the decode probe, 24 KB and 16 KB with everything. Making them `static` would save 8 to 16 KB each where they are copied.
* The eighth round's length scan and the A1 round leave every probe unchanged (the probes do not call `scan_lengths`), the A3 fix takes 16 bytes of code, and A64 is unchanged throughout.

The freestanding links that [`tools/verify.py`](../../tools/verify.py) builds take 1,973,008 bytes for `aarch64-unknown-none` and 1,838,536 for `x86_64-unknown-none`, against 1,895,768 and 1,760,200 in the frozen-tree section. Built from exports at one path, so that the source paths in panic locations are the same length: 1,900,488 and 1,765,160 at `714eb3d`, 1,909,312 and 1,774,216 at `250c3f9` (before the tenth round), 2,174,504 and 2,039,736 at `75f4f76` (four copies of `SHORT_LENGTHS`), and 1,977,712 and 1,843,192 at `f0b2211`. The tenth round with step 52 adds 68 KB to each, nearly all of it the one table.
