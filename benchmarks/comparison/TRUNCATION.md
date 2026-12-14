# x86 error precedence at the input boundary

The [optional differential](src/bin/check_truncation.rs) checks the 33
negative rows where the pinned iced decoder returns `NoMoreBytes` and
Varcha's strict decoder returns `Invalid`. Both reject every row.
The [main decoder comparison](../../backends/x86/examples/check_decoder.rs)
keeps these rows in `invalid_wrong_error`. This extra check fails if
either decoder changes its answer.

## Reproduce

Use the [comparison workspace](Cargo.toml) with its normal sibling checkouts.
The [valeria-org/iced fixtures](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder)
and Rust decoder come from revision `eb021de2c9296bd3916fbc0645de1882d766aa33`.
From the Varcha workspace run

```text
python benchmarks/comparison/options.py
cargo run --frozen --manifest-path benchmarks/comparison/Cargo.toml --features truncation-check --bin check_truncation
```

The Python inventory verifies the pinned fixture hashes. Cargo's frozen
mode uses the existing lockfile and cached dependencies. A local path
dependency still needs the specified checkout. The checker reads the
named fixture lines directly and never executes instruction bytes.

| Fixture | One-based lines | Original rows | Additional inputs |
|---|---|---:|---:|
| DecoderTest16.txt | 2020, 2204, 2208, 2700, 2722 | 5 | 1,280 |
| DecoderTest32.txt | 2020, 2204, 2208, 2700, 2722 | 5 | 1,280 |
| DecoderTest64.txt | 21–30 | 10 | 2,560 |
| DecoderTestMisc64.txt | 22, 29–31, 37, 48–54, 64 | 13 | 3,328 |
| **Total** | | **33** | **8,448** |

Every additional input makes iced return `InvalidInstruction` and consume
the entire supplied span. Strict Varcha continues to return `Invalid`
for both final and non-final input. The counts above exclude the positive
controls and distinguish fixture rows even if two rows share raw bytes.

## Twenty complete instruction shapes

| Bytes | Disabled or mode-incompatible interpretation | Rows |
|---|---|---:|
| `9E`, `9F` | SAHF, LAHF with NoLahfSahf64 in long mode | 2 |
| `DB E5`, `DF E1`, `DF E2` | Historical x87 FRSTPM, FNSTDW AX, FNSTSG AX | 12 |
| `0F 04`, `0F 0A` | Historical STOREALL, CL1INVMB | 6 |

The checker appends one byte, trying every value from 00 to FF. In all
5,120 cases the default structural decoder consumes only the original
one or two bytes and reports the nominal operation as unavailable.
Canonical encoding returns `Profile` and leaves the output untouched.
Each positive control selects an enabled profile, switching to 32-bit
mode for the historical operations, and verifies that both decoders
accept the original bytes alone. The Varcha encoder reproduces them.

The fork's [x87](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder/table_de/data_legacy.rs#L441-L448),
[historical 0F](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder/table_de/data_legacy.rs#L4167-L4220)
and [SAHF/LAHF](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder/table_de/data_legacy.rs#L6931-L6949)
entries select a generic invalid handler for these mode or option
combinations. That handler [requests ModRM](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder/handlers.rs#L101-L107).
The [bitness dispatcher](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder/handlers.rs#L395-L401)
and [options dispatcher](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder/handlers.rs#L569-L585)
perform that read even when the last supplied byte already completes
the known shape. This accounts for the byte consumed from the next
instruction. The checker makes no claim about hardware fetch behavior.

Independent references give the fixed encodings of
[SAHF](https://www.felixcloutier.com/x86/sahf),
[LAHF](https://www.felixcloutier.com/x86/lahf)
and the [old x87 operations](https://fd.lod.bz/rbil/opcode/other.html).
For STOREALL and CL1INVMB the comparison uses the
[documented Varcha dialect assumptions](../../backends/x86/HISTORICAL.md).
In particular, recognizing an old shape under a newer profile does
not establish what any particular CPU would do with it.

## Thirteen impossible MOV lengths

After its prefixes and opcode, [MOV B8+rd](https://www.felixcloutier.com/x86/mov)
requires exactly 2, 4 or 8 immediate bytes in these rows. Every completed
instruction would exceed the [architectural 15-byte limit](https://cdrdv2-public.intel.com/843847/253666-sdm-vol-2a-dec-24.pdf#page=50).
Varcha checks the known field end before requesting input in
[`Cursor::number`](../../backends/x86/src/read.rs).
Both Varcha policies report `Invalid` immediately. The reference
[prioritizes missing bytes](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder.rs#L1254-L1262)
until [15 bytes are available](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder.rs#L1449-L1455).

For each row, the checker fills the buffer to exactly 15 bytes with
each of the 256 possible repeated byte values. These 3,328 bounded
probes do not enumerate all multibyte suffix combinations. A separate
control removes just enough redundant `26` prefixes to make the completed
MOV fit. At byte 14 Varcha requests one byte from a continuing stream
or returns `Truncated` on final input. Both decoders accept the completed
15-byte control.
