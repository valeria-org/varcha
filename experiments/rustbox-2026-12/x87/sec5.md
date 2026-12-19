
## A cheaper out-of-line reader: not closed

A fifth attempt from `main` at `9b449c0`, time-boxed to 90 minutes: make the out-of-line reader cheaper for `floating64`'s 14 heads with a lead 66 without touching the inline loops. Same host, compiler and method; timing on core 6, counting on core 7, load 0.9 to 1.0; every binary built inside `varcha-ws` by rustc 1.100.1. No product change is kept: C1 on `floating64` did not close. Raw figures are the `ool-*` files in [x87/](x87/).

### Per-record costs

Repeated 64-bit shapes, `inst-next` in `shapes`, instructions and cycles per record at `9b449c0`:

| Shape | Instructions | Cycles |
|---|---:|---:|
| `89 0c 47` (`mov [rdi+rax*2], ecx`) | 176.2 | 24.8 |
| `66 89 0c 47` | 281.5 | 39.9 |
| `45 03 14 4f` | 176.8 | 25.2 |
| `66 45 03 14 4f` | 283.5 | 37.9 |
| `d9 ee` (FLDZ) | 265.8 | 40.1 |

A head with a lead 66 costs about 105 instructions and 13 to 15 cycles more than its unprefixed form. It leaves the plain head at the vector exit, misses the vector heads' lead test and calls `other_inst`, whose large frame saves the callee-saved registers; there the WAIT and x87 tests, then `plain66` (`recognize` with the override, through the window's reads), then the record fill, which writes the 48-byte record to the caller's slot. The cursor then reads the length back from the record's packed word, and that word is stored only after the fill has its operand kinds: the next start waits on the whole out-of-line record, about 38 to 40 cycles, where an inline head's next start waits on one read of `SHORT_LENGTHS`.

### Attempts

| Change | Inline loops | Result |
|---|---|---|
| `other_inst` reduced to a small frame for a lead 66 in a complete long-mode window: a head read at fixed positions (`opsize_full`, checked against `recognize` with the override in the test of the full heads), alignment padding, and the record fill; every other record in `other_inst_rest` | Byte-identical to `9b449c0` | `66 89 0c 47` 281.5 → 236.7 instructions and 39.9 → 37.5 cycles, 7.84 → 6.95 ns. `floating64` 157.0 → 156.5 instructions and 23.8 → 23.7 cycles per record. Ten gate pairs (load 0.9 to 1.0): `floating64` C1 1.028 → 0.993 (0.958–1.036), but its `inst-next` 0.998 (0.996–1.004) in time, against iced's own spread; the long-mode records 0.999 to 1.010 in time (cpp 1.010, 1.006–1.012) with byte-identical loops, from placement |
| The record into an `Option` slot of the cursor and the length returned in a register | The cursor's call site changed every long-mode and legacy record loop (`inst_next::long` 3,050 → 2,835 lines, 2,461 changed) | `66 89 0c 47` 33.2 cycles, but `floating64` 23.7 → 25.0 cycles per record |
| The record and its length returned together, so that the length lies beside the record | Every record loop changed | mixed 140.5 → 163.0 instructions and 21.5 → 42.5 cycles per record |

`#[cold]` on the call site was not tried apart: it changes the call site, as the two rejected rows do.

### Why it does not close

`floating64`'s records cost what integer records cost but for its 14 heads with a lead 66 (about 13 to 15 extra cycles each, about 0.75 cycles per record, 3% of its 23.7) and 3 FLDZ (about 0.17 cycles per record, 0.7%). Its C1 straddles: 0.96–1.03 per run in the fourth round's standing, the ten-pair medians 0.993 to 1.028 by binary, with iced bimodal on this stream (4.4 to 4.8 ns). Inside `other_inst` the cost cannot fall far, since the next start waits on the out-of-line record however fast it is built; taking the length off that chain needs the cursor's call site to receive it apart, and every form of that changed the inline loops, by 1.3 to 21 cycles per record. Placing a reader in or after the inline head instead cost the long-mode records 1.4 to 15% (the third and fourth rounds). With the inline loops as they are, the remaining 1 to 3% on `floating64` is not available; the small-frame `other_inst` of the first row is a free 1.5-cycle gain per 66 record if the coordinator wants it, kept out of the tree as [ool-small-frame.patch](x87/ool-small-frame.patch), which applies to `9b449c0`.
