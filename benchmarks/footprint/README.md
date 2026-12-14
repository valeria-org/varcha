# Footprint

Record sizes, peak stack per call and code size per use case, for gate C7 in the [release ledger](../../STATUS.md). Windows x64, rustc 1.100.1, release builds with `codegen-units = 1`, measured on 14 December 2026.

```sh
cargo run --release --offline --manifest-path benchmarks/footprint/Cargo.toml --features stack -- D:/binsnake/disassemblers/varcha/target/inputs
python tools/footprint.py
```

## Record sizes

The gate asks for at most 48 bytes for x86 and 40 for A64, with 32–40 as the aim for x86.

| Type | Bytes |
|---|---:|
| `x86::Inst` | 48 |
| `x86::CompactInstruction` | 48 |
| `arm::Inst` | 32 |
| `arm::CompactInstruction` | 40 |
| `NativeRecord` | 56 |
| `NativeView` | 48 |
| `Summary` | 40 |
| `Snapshot` | 88 |
| `Instruction` | 304 |
| `Operand` | 32 |
| `Effects` | 32 |
| `Statement` | 320 |
| `Mapping` | 80 |

`x86::Inst` and `arm::Inst` own their data. `x86::CompactInstruction`, `arm::CompactInstruction` and `NativeView` borrow the input and the decoder. `Instruction` is the expanded interchange record and `Statement` is a layout slot.

## Peak stack per call

[`src/main.rs`](src/main.rs) paints a 64 KiB region below the caller with a pattern, makes one call and finds the deepest word the call changed. The figure is that depth minus an empty call's. A function with a known 10,000-byte local array measures 10,040 bytes, and the report checks this on every run. Each entry point runs on these inputs:

* Every locked x86 form ID, in both operand shapes, under its dialect profile in each mode.
* The first 20,000 instructions of each pinned x86 stream.
* Every locked A64 form ID through its representative word.
* 200,000 random A64 words.

The column "Reached by" names the first input that reached the peak.

Bytes below the caller's frame, beyond an empty call (24 bytes). A known 10,000-byte frame measures 10040.

| Entry point | Peak bytes | Calls | Reached by |
|---|---:|---:|---|
| `arm::CompactDecoder::decode_inst` | 2880 | 88281 | fmaxnmp (64548000) |
| `arm::CompactDecoder::read` | 2864 | 88281 | fmaxnmp (64548000) |
| `arm::Inst::to_instruction` | 4096 | 88281 | fmaxnmp (64548000) |
| `arm::audit::audit` | 2816 | 88281 | fmaxnmp (64548000) |
| `arm::decode` | 3344 | 88281 | fmaxnmp (64548000) |
| `arm::encode` | 3456 | 88281 | fmaxnmp (64548000) |
| `format_into (A64)` | 4184 | 88281 | fcpy (0550c000) |
| `format_into (Fast)` | 2880 | 91014 | 64-bit mov (66c747500200) |
| `format_into (GAS)` | 2880 | 91014 | 64-bit mov (66c747500200) |
| `format_into (Intel)` | 2880 | 91014 | 64-bit mov (66c747500200) |
| `x86::CompactDecoder::decode` | 2064 | 91014 | 64-bit vprefetchnta (c5f81803) |
| `x86::CompactDecoder::decode_inst` | 3016 | 91014 | 16-bit fnstsw (dfe0) |
| `x86::CompactDecoder::summary` | 2304 | 91014 | 64-bit vprefetchnta (c5f81803) |
| `x86::Inst::mnemonic` | 752 | 91014 | 64-bit vprefetchnta (c5f81803) |
| `x86::Inst::to_instruction` | 1200 | 91014 | 64-bit vprefetchnta (c5f81803) |
| `x86::analyze (effects)` | 656 | 91014 | 64-bit vprefetchnta (c5f81803) |
| `x86::decode` | 3328 | 91014 | 64-bit vprefetchnta (c5f81803) |
| `x86::encode` | 1936 | 91014 | 64-bit vprefetchnta (c5f81803) |
| `x86::op_info_for` | 8608 | 91014 | 64-bit vprefetchnta (c5f81803) |

| Relocation of a whole stream | Peak bytes | Instructions |
|---|---:|---:|
| `relocate_owned` (mixed) | 5320 | 282 |
| `relocate_owned` (backend) | 5320 | 103117 |
| `relocate_owned` (cpp) | 5320 | 79790 |
| `relocate_owned` (holdout) | 5320 | 120891 |

Caveat: the figures count bytes the call writes. Windows probes the pages of a frame larger than 4 KiB by reading them, and the scan cannot see those reads. A frame that reserves more than it writes therefore needs up to one page more than shown. `x86::op_info_for` has the deepest stack, 8.6 KiB. Reducing it is open. Every decode, format, encode and effects call stays under 4.2 KiB. Relocating a whole stream through `relocate_owned` peaks at 5.3 KiB, whatever the stream length.

## Code size

[`tools/footprint.py`](../../tools/footprint.py) builds [`src/bin/probe.rs`](src/bin/probe.rs) once per feature set. Each probe decodes input read at run time and calls every entry point of its use case. The table subtracts the probe built with no features, which holds only the standard library and the harness: 103,640 bytes of code and 37,836 of read-only data. The x86 decode probe expands each packed record into the general record, so it includes the full decoder.

| Use case | Code (.text) | Read-only data (.rdata) | Total |
|---|---:|---:|---:|
| x86 decode | 266,560 | 164,088 | 430,648 |
| x86 decode, format | 416,048 | 179,592 | 595,640 |
| x86 decode, format, encode, info, relocate | 541,648 | 213,968 | 755,616 |
| A64 decode | 167,616 | 37,160 | 204,776 |
| A64 decode, format | 266,896 | 101,024 | 367,920 |
| A64 decode, format, encode, info, relocate | 393,248 | 108,368 | 501,616 |
| Both families, everything | 908,576 | 317,040 | 1,225,616 |

The freestanding AArch64 link that [`tools/verify.py`](../../tools/verify.py) builds took 1,378,256 bytes at the baseline commit. The x86-64 freestanding target is not installed on this host.
