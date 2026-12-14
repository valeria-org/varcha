# Historical x87 coprocessor instructions

The `old-fpu` extension (`OLD_FPU`, bit 25 of `Profile::extensions_hi`) selects
three historical encodings in 16- and 32-bit code. It groups operations from
two different coprocessors. Enabling it makes no claim that any one device
implements all three.

| Bytes | Instruction | Coprocessor | Effect |
|---|---|---|---|
| `DB E5` | `frstpm` | Intel 287XL | Resets the coprocessor's protected-mode indication. |
| `DF E1` | `fnstdw ax` | Intel 387SL | Writes the device word to AX. |
| `DF E2` | `fnstsg ax` | Intel 387SL | Writes the signature word to AX. |

The [Intel M80C287 data sheet, page 28](https://mark-ogden.uk/files/intel/publications/271092-005%2080C287%2080-Bit%20CHMOS%20III%20Numeric%20Processor%20Extension-Nov91.pdf#page=28)
lists `DB F4` for FRSTPM. [Michal Necasek's 287XL measurements](https://www.os2museum.com/wp/a-completely-useless-instruction/)
distinguish the encodings by the saved environment format. Varcha uses the
observed `DB E5` and keeps `DB F4` assigned to `fcomi st, st(4)`. The
[RBIL opcode list](https://fd.lod.bz/rbil/opcode/other.html) documents the two
387SL words and their dependence on prior initialization. The decoder records
the AX writes without inferring the values. The three operations leave TOP
unchanged and have no modeled RFLAGS effects. FPU status bits, saved environment
contents and coprocessor exceptions are outside this model.

## Decoding and construction

By default the decoder consumes both bytes, identifies the operation and marks
it unavailable. Strict decoding (`STRICT_ENCODING`) returns `Error::Invalid`
when the historical extension is absent or the mode is 64. Long mode also
produces an invalid-mode diagnostic on a structural record. With the extension
selected in a legacy mode, `NO_X87` still disables the operation. Encoding
requires an available form.

```rust
use varcha_core::{Profile, Target};
use varcha_x86::{OLD_FPU, Register, X87Op, encode, x87};

let profile = Profile::new(Target::X86, 32).with_extensions_hi(OLD_FPU);
let store = x87(profile, X87Op::Fnstdw, &[Register::AX.into()]).unwrap();
let mut bytes = [0; 2];
assert_eq!(encode(&store, 0, &mut bytes), Ok(2));
assert_eq!(bytes, [0xdf, 0xe1]);
```

`X87Op::Frstpm` takes no operands. `X87Op::Fnstdw` and `X87Op::Fnstsg`
require AX even with a redundant `66` operand-size prefix. Canonical encoding
drops that prefix. As elsewhere in the x87 API, `9B` WAIT is a separate
instruction. Represent FSTDW or FSTSG as WAIT followed by its FN form.

## Independent checks

The [pinned iced decoder corpus](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder)
has ten valid OldFpu examples, five each in 16- and 32-bit modes.
The [instruction-info corpus](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/InstructionInfo/InstructionInfoTest_32.txt#L1063-L1075)
adds five effect checks including the two waiting sequences.

Twelve complete two-byte inputs differ in error classification. They cover
the three encodings with the extension off in all three modes, plus the same
encodings with it on in 64-bit mode. The fork records `NoMoreBytes`.
Varcha returns `Invalid` under strict decoding because a further byte cannot
change the fixed ModRM. [The fixture test](tests/x87_info.rs) checks all twelve,
with and without a following NOP and with both streaming and final input.
An ESC byte alone still requests more input or reports truncation at EOF.

The [offline matrix](tests/x87.rs) exercises 216 combinations of opcode,
operand-size prefix, mode, extension and policy, including summary decoding.
From the workspace root, use a sibling iced checkout at the pinned revision
for the optional comparisons.

```powershell
cargo test -p varcha-x86 --all-features --test x87 --test x87_info
$env:VARCHA_ICED_FIXTURES = (Resolve-Path ../iced/src/UnitTests/Intel).Path
cargo test -p varcha-x86 --all-features --test x87_info -- --ignored
cargo run -p varcha-x86 --all-features --example check_decoder -- ../iced/src/UnitTests/Intel/Decoder --x87-effects
```
