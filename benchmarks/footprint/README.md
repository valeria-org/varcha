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
| `Mapping` | 104 |

`x86::Inst` and `arm::Inst` own their data. `x86::CompactInstruction`, `arm::CompactInstruction` and `NativeView` borrow the input and the decoder. `Instruction` is the expanded interchange record and `Statement` is a layout slot. `Mapping` grew from 80 to 104 bytes in the fifth C4 round (14 December 2026), when it gained the 28-byte `Scratch` storage in which layout keeps each instruction's encoding; the other sizes do not depend on the host.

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

## rustbox, 14 December 2026

Linux 7.0.0 on an Intel Core Ultra 7 265, rustc 1.100.1, commit `a43b44a`, release builds with `codegen-units = 1` and `CARGO_INCREMENTAL=0` (the host's user-level Cargo configuration enables incremental compilation, which changes the generated code), linked by clang with mold.

```sh
CARGO_INCREMENTAL=0 cargo run --release --offline --manifest-path benchmarks/footprint/Cargo.toml --features stack --bin varcha-footprint -- target/inputs
CARGO_INCREMENTAL=0 python3 tools/footprint.py
```

Record sizes are the same as on Windows.

### Peak stack per call

The harness first measured nothing here: `scan` read the painted region through a frame as large as the region, and on x86-64 Linux the stack probes of such a frame store to every page, overwriting the pattern before it was read. `paint` now records where its array lies and `scan` reads that region from a small frame. Linux probes count as writes, so the Windows caveat about probed but unwritten pages does not apply to these figures.

Bytes below the caller's frame, beyond an empty call (0 bytes). A known 10,000-byte frame measures 10016.

| Entry point | Peak bytes | Calls | Reached by |
|---|---:|---:|---|
| `arm::CompactDecoder::decode_inst` | 1312 | 88281 | smlall (c1000000) |
| `arm::CompactDecoder::read` | 1296 | 88281 | smlall (c1000000) |
| `arm::Inst::to_instruction` | 2848 | 88281 | smlall (c1000000) |
| `arm::audit::audit` | 1776 | 88281 | smlall (c1000000) |
| `arm::decode` | 2368 | 88281 | smlall (c1000000) |
| `arm::encode` | 2432 | 88281 | smlall (c1000000) |
| `format_into (A64)` | 3480 | 88281 | fcpy (0550c000) |
| `format_into (Fast)` | 2520 | 91027 | 64-bit mov (66c747500200) |
| `format_into (GAS)` | 2520 | 91027 | 64-bit mov (66c747500200) |
| `format_into (Intel)` | 2520 | 91027 | 64-bit mov (66c747500200) |
| `x86::CompactDecoder::decode` | 1712 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::CompactDecoder::decode_inst` | 2656 | 91027 | 16-bit fiadd (de07) |
| `x86::CompactDecoder::summary` | 1920 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::Inst::mnemonic` | 592 | 91027 | 16-bit pshufb (0f3800ca) |
| `x86::Inst::to_instruction` | 1008 | 91027 | 16-bit pshufb (0f3800ca) |
| `x86::analyze (effects)` | 512 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::decode` | 2992 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::encode` | 1408 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::op_info_for` | 7808 | 91027 | 64-bit vprefetchnta (c5f81803) |

| Relocation of a whole stream | Peak bytes | Instructions |
|---|---:|---:|
| `relocate_owned` (mixed) | 5048 | 282 |
| `relocate_owned` (backend) | 5048 | 103117 |
| `relocate_owned` (cpp) | 5048 | 79790 |
| `relocate_owned` (holdout) | 5048 | 120891 |

The System V calling convention needs smaller frames than Windows x64, which reserves shadow space and saves more registers: every entry point peaks lower than in the Windows table. `x86::op_info_for` is again the deepest, at 7.6 KiB. Every decode, format, encode and effects call stays under 3.5 KiB, and whole-stream relocation peaks at 4.9 KiB.

### Code size

ELF images keep read-only data in `.rodata` and, for constant tables holding addresses in a position-independent executable, `.data.rel.ro`; the table counts both. The baseline probe holds 246,931 bytes of code and 23,492 of read-only data.

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 278,784 | 275,296 | 554,080 |
| x86 decode, format | 430,080 | 289,136 | 719,216 |
| x86 decode, format, encode, info, relocate | 556,224 | 354,552 | 910,776 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 273,600 | 108,408 | 382,008 |
| A64 decode, format, encode, info, relocate | 401,568 | 113,360 | 514,928 |
| Both families, everything | 933,584 | 464,504 | 1,398,088 |

The x86 rows grew since the Windows table, which was measured at `8c71db5`. Built here at that commit, the x86 decode probe adds 261,504 bytes of code and 147,216 of `.rodata` to the baseline, close to the Windows 266,560 and 164,088. At `a43b44a` it adds 278,784 and 264,312: the decode rounds since then added about 117 KB of tables. The freestanding links of [`tools/verify.py`](../../tools/verify.py), which now builds without incremental compilation, took 1,841,552 bytes for `aarch64-unknown-none` and 1,711,536 for `x86_64-unknown-none` at `4419038`.

### After the C5 printing round

At `5ef5964`, the merge of the [C5 printing round](../arm/c5/README.md#printing-round-14-december-2026), the harness also measures the new `arm::format_inst`, and the A64 format probe calls it after `format_into`. Same host, compiler and commands as above. Entry points not listed kept their peak.

| Entry point | Peak bytes at `a43b44a` | Peak bytes at `5ef5964` | Reached by |
|---|---:|---:|---|
| `arm::format_inst` | | 3576 | fcpy (0550c000) |
| `format_into (A64)` | 3480 | 3288 | fcpy (0550c000) |
| `x86::CompactDecoder::decode` | 1712 | 1824 | 64-bit vprefetchnta (c5f81803) |
| `x86::CompactDecoder::decode_inst` | 2656 | 2736 | 16-bit fiadd (de07) |
| `x86::op_info_for` | 7808 | 7792 | 64-bit vprefetchnta (c5f81803) |
| `relocate_owned`, each of the four streams | 5048 | 5160 | |

Every decode, format, encode and effects call still peaks under 3.5 KiB, `arm::format_inst` deepest at 3,576 bytes; whole-stream relocation peaks at 5.0 KiB.

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 283,632 | 274,960 | 558,592 |
| x86 decode, format | 436,944 | 288,584 | 725,528 |
| x86 decode, format, encode, info, relocate | 562,784 | 350,864 | 913,648 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 357,856 | 116,624 | 474,480 |
| A64 decode, format, encode, info, relocate | 485,312 | 121,592 | 606,904 |
| Both families, everything | 1,021,328 | 469,016 | 1,490,344 |

The A64 format rows grew by 84,256 bytes of code and 8,216 of read-only data. The printing round instantiates the general printer for its plain-line output as well as for `Printer`, prints the common layouts straight from the word, adds `format_inst` and adds a 672-entry register-name table; its [static costs](../arm/c5/README.md#static-costs) break the growth down. The x86 rows moved by less than 5 KB with the decode and format rounds merged since `a43b44a`. A64 decoding is unchanged.
