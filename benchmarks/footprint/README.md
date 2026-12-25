# Footprint

Record sizes, peak stack per call and code size per use case, for gate C7 in the [release ledger](../../STATUS.md).

> **Current `rustbox` standing (ABI 10, 25 December 2026).** All 10 active targets (`1..=10`) are measured with zero heap allocations; freestanding links take **3,733,656 bytes** (`aarch64-unknown-none`) and **3,545,728 bytes** (`x86_64-unknown-none`). See [the latest `rustbox` section](#rustbox-after-pre-10-rust-api-normalization-25-december-2026) below. The peak-stack and code-size tables immediately following the record sizes are historical Windows x64 (`i5-9600KF`, 14 December 2026) snapshots.

```sh
cargo run --release --offline --manifest-path benchmarks/footprint/Cargo.toml --features stack -- D:/binsnake/disassemblers/varcha/target/inputs
python tools/footprint.py
```

## Record sizes

The gate asks for at most 48 bytes for x86 and 40 for A64, with 32–40 as the aim for x86. Current ABI 10 sizes on 64-bit hosts across all 10 active targets:

| Type | Bytes |
|---|---:|
| `x86::Inst` | 48 |
| `x86::CompactInstruction` | 48 |
| `arm::Inst` | 32 |
| `arm::CompactInstruction` | 40 |
| `mips`, `power`, `cil`, `evm`, `lua`, `cpython`, `wasm`, `riscv` (`Inst` and `CompactInstruction`) | 32 each |
| `NativeRecord` | 56 |
| `NativeView` | 48 |
| `NativeDecoder` | 48 |
| `x86::CompactDecoder` | 40 |
| `arm::CompactDecoder` | 40 |
| `mips::CompactDecoder` | 40 |
| `power::CompactDecoder` | 32 |
| `cil::CompactDecoder` | 1 |
| `evm::CompactDecoder` | 4 |
| `lua::CompactDecoder` | 8 |
| `cpython::CompactDecoder` | 40 |
| `wasm::CompactDecoder` | 2 |
| `riscv::CompactDecoder` | 40 |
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

## rustbox, frozen 0.1 tree, 15 December 2026

The library code is that of `cb78719`, the 0.1 freeze of `5905e5a`. The harness and probe are those of `862430b`, which add `x86::InstFormatter::format_bytes` from the C4 storage round (`ba7ed8e`, merged at `48e2f69`). The host, compiler and commands are the same as above, with `target/inputs` restored from the bench data. To attribute the growth, the same commands ran at the merge of every round since `5ef5964`, each tree exported with `git archive`, using that tree's own harness and probe. At `9130fb2`, the merge that recorded the previous section, they reproduce both of its tables exactly.

### Record sizes

All sizes match the Windows table. `Mapping` is 104 bytes, against 80 at `a43b44a` and `5ef5964`: the fifth C4 round (`1df510c`, merged at `02c916e`) gave each mapping the `Scratch` storage of its statement.

### Peak stack per call

The harness measures `format_bytes` once per syntax. One formatter per syntax lives across all inputs, as in a lister, so its form cache both misses and hits.

Bytes below the caller's frame, beyond an empty call (0 bytes). A known 10,000-byte frame measures 10016.

| Entry point | Peak bytes | Calls | Reached by |
|---|---:|---:|---|
| `arm::CompactDecoder::decode_inst` | 1312 | 88281 | smlall (c1000000) |
| `arm::CompactDecoder::read` | 1296 | 88281 | smlall (c1000000) |
| `arm::Inst::to_instruction` | 2848 | 88281 | smlall (c1000000) |
| `arm::audit::audit` | 1776 | 88281 | smlall (c1000000) |
| `arm::decode` | 2368 | 88281 | smlall (c1000000) |
| `arm::encode` | 2432 | 88281 | smlall (c1000000) |
| `arm::format_inst` | 3576 | 88281 | fcpy (0550c000) |
| `format_into (A64)` | 3288 | 88281 | fcpy (0550c000) |
| `format_into (Fast)` | 2520 | 91027 | 64-bit mov (66c747500200) |
| `format_into (GAS)` | 2520 | 91027 | 64-bit mov (66c747500200) |
| `format_into (Intel)` | 2520 | 91027 | 64-bit mov (66c747500200) |
| `x86::CompactDecoder::decode` | 1824 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::CompactDecoder::decode_inst` | 2624 | 91027 | 16-bit fiadd (de07) |
| `x86::CompactDecoder::summary` | 1952 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::Inst::mnemonic` | 592 | 91027 | 16-bit pshufb (0f3800ca) |
| `x86::Inst::to_instruction` | 1008 | 91027 | 16-bit pshufb (0f3800ca) |
| `x86::InstFormatter::format_bytes (Fast)` | 2840 | 91027 | 64-bit mov (66c747500200) |
| `x86::InstFormatter::format_bytes (GAS)` | 2840 | 91027 | 64-bit mov (66c747500200) |
| `x86::InstFormatter::format_bytes (Intel)` | 2840 | 91027 | 64-bit mov (66c747500200) |
| `x86::analyze (effects)` | 512 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::decode` | 2992 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::encode` | 1408 | 91027 | 64-bit vprefetchnta (c5f81803) |
| `x86::op_info_for` | 7792 | 91027 | 64-bit vprefetchnta (c5f81803) |

| Relocation of a whole stream | Peak bytes | Instructions |
|---|---:|---:|
| `relocate_owned` (mixed) | 5944 | 282 |
| `relocate_owned` (backend) | 5944 | 103117 |
| `relocate_owned` (cpp) | 5944 | 79790 |
| `relocate_owned` (holdout) | 5944 | 120891 |

Against `5ef5964` these peaks moved. Every other entry point kept its peak at every merge.

| Entry point | `5ef5964` | Frozen tree | Moved by |
|---|---:|---:|---|
| `relocate_owned`, each stream | 5160 | 5944 | +1024 in the fifth C4 round (`02c916e`, per-statement storage); −240 in the seventh decode round (`59b9cc5`) |
| `x86::CompactDecoder::decode_inst` | 2736 | 2624 | −96 in the seventh decode round (`59b9cc5`, vector heads in the reader's frame); −16 with the facade record cursors (`14eaf65`) |
| `x86::CompactDecoder::summary` | 1920 | 1952 | +32 in the seventh decode round (`59b9cc5`) |
| `format_into` (Intel, GAS, Fast) | 2520 | 2520 | +16 with the per-operand options provider (`412a5a3`), −16 with NASM `o64` and XCHG order (`5905e5a`) |
| `x86::InstFormatter::format_bytes`, each syntax | | 2840 | New in the harness. All three syntaxes peak on the same input as `format_into` |

Every decode, format, encode and effects call still peaks under 3.5 KiB, `arm::format_inst` deepest at 3,576 bytes. Listing through `format_bytes` takes 320 bytes more than `format_into` on an expanded instruction. `x86::op_info_for` stays at 7.6 KiB, and whole-stream relocation now peaks at 5.8 KiB.

### Code size

The first table uses the probe of the previous sections, which predates `format_bytes`, so it compares directly with them.

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 288,080 | 275,624 | 563,704 |
| x86 decode, format | 443,696 | 289,976 | 733,672 |
| x86 decode, format, encode, info, relocate | 588,000 | 437,024 | 1,025,024 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 357,856 | 116,632 | 474,488 |
| A64 decode, format, encode, info, relocate | 490,480 | 122,520 | 613,000 |
| Both families, everything | 1,046,832 | 555,912 | 1,602,744 |

The baseline probe is unchanged at 246,931 bytes of code and 23,492 of read-only data. Growth since `5ef5964`, as code + read-only data in bytes, by the merge that caused it:

| Round (merge) | x86 decode | x86 decode, format | x86 everything | A64 everything | Both families |
|---|---:|---:|---:|---:|---:|
| A3 second round and E1 names (`053dc81`, `04a192a`) | 0 | 0 | 0 | 0 | 0 |
| Second A64 round, B2 and B3 (`064753b`) | 0 | 0 | 0 | 2,544 + 752 | 2,448 + 752 |
| Fifth C4 round: per-statement storage (`02c916e`) | 0 | 0 | 3,152 + 200 | 2,624 + 176 | 2,592 + 176 |
| Seventh x86 decode round (`59b9cc5`) | −800 + 512 | −736 + 552 | 7,328 + 84,976 | 0 | 5,696 + 84,976 |
| A4: NASM placement and options provider (`412a5a3`) | 0 | 816 + 40 | 816 + 40 | 0 | 816 + 40 |
| A5: second references, COMX length (`c598cab`) | 16 + 0 | 16 + 0 | −32 + 0 | 0 | −32 + 0 |
| E1 rest and MXCSR `ftz` (`83b2d88`) | 0 | 0 | 0 | 0 | 0 |
| Facade record cursors (`14eaf65`) | 5,232 + 152 | 5,392 + 152 | 12,688 + 296 | 0 | 12,720 + 304 |
| C4 `format_bytes` (`48e2f69`), not called by this probe | 0 | 0 | 0 | 0 | 0 |
| A4: NASM `o64` and XCHG order (`5905e5a`) | 0 | 1,264 + 648 | 1,264 + 648 | 0 | 1,264 + 648 |
| Total | 4,448 + 664 | 6,752 + 1,392 | 25,216 + 86,160 | 5,168 + 928 | 25,504 + 86,896 |

* The seventh decode round accounts for nearly all the read-only growth: 84,976 bytes, only in the probes that relocate. Built with just `x86,relocate`, the probe gains 35,120 bytes of read-only data at `b3dbd32`, which reads the map 0F vector heads in the reader's frame, and 48,832 at `2bdac15`, which does the same for maps 0F38 and 0F3A. The decode probe, which reads through `decode_inst`, gained 512 bytes in that round.
* The facade record cursors with per-mode readers (`14eaf65`) add 5.2 KB of code to x86 decoding and 12.7 KB with every feature.
* The fifth C4 round adds 3.2 KB to x86 relocation and 2.6 KB to A64 relocation. The second A64 round (B3, literal expansion beyond 1 MiB) adds 2.5 KB to A64 relocation.
* The A4 NASM rounds add 2.1 KB of code and 0.7 KB of data to formatting. A3's MXCSR work and the E1 renames leave every probe unchanged, and A5 moves them by 32 bytes at most.
* A64 decoding is unchanged. A64 printing gained 8 bytes of read-only data in the second A64 round.

With `862430b` the x86 format probe also lists every record through `InstFormatter::format_bytes` in all five syntaxes. Only the rows with format change:

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode, format | 492,448 | 344,696 | 837,144 |
| x86 decode, format, encode, info, relocate | 637,072 | 491,744 | 1,128,816 |
| Both families, everything | 1,095,904 | 610,624 | 1,706,528 |

These 49 KB of code and 55 KB of read-only data are the packed-record listing path, which `InstFormatter` shares with `x86::format_inst`, including the Fast byte path. A program that formats only expanded instructions does not link it.

The freestanding links of [`tools/verify.py`](../../tools/verify.py) took 1,895,768 bytes for `aarch64-unknown-none` and 1,760,200 for `x86_64-unknown-none`, against 1,841,552 and 1,711,536 at `4419038`.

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

## rustbox, after the twelfth decode round, 19 December 2026

Measured on `main` at `e0316b6` (after the third through fifth x87 rounds, the eleventh round and the twelfth round) with rustc 1.100.1 and `CARGO_INCREMENTAL=0`, using the same harness and probes.

### Record sizes

Unchanged: `x86::Inst` 48 bytes, `x86::CompactInstruction` 48, `arm::Inst` 32, `arm::CompactInstruction` 40, `NativeRecord` 56, `NativeView` 48, `Summary` 40, `Snapshot` 88, `Instruction` 304, `Operand` 32, `Effects` 32, `Statement` 320, `Mapping` 104.

### Peak stack per call

Bytes below the caller's frame, beyond an empty call (0 bytes). Against the tenth-round table, three x86 decode peaks moved (`x86::CompactDecoder::decode` 1,840 → 1,920 bytes, `x86::CompactDecoder::decode_inst` 2,624 → 2,720, `x86::decode` 3,008 → 3,024); every other entry point (`arm::format_inst` 3,576, `x86::InstFormatter::format_bytes` 2,840, `x86::op_info_for` 7,792, `relocate_owned` 5,944 on every stream) is unchanged.

### Code size

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 298,736 | 397,352 | 696,088 |
| x86 decode, format | 502,240 | 468,984 | 971,224 |
| x86 decode, format, encode, info, relocate | 650,336 | 645,408 | 1,295,744 |
| A64 decode | 174,784 | 47,536 | 222,320 |
| A64 decode, format | 357,856 | 116,632 | 474,488 |
| A64 decode, format, encode, info, relocate | 490,480 | 122,520 | 613,000 |
| Both families, everything | 1,109,440 | 764,288 | 1,873,728 |

Baseline probe: `.text` 246,931 bytes, read-only data 23,492 bytes. Growth in read-only data since `f0b2211` reflects the third x87 round (doubling `CACHE` to 16 KB, copied into crates that inline the head), the eleventh round's `OPSIZE_HEADS` (256 bytes) and the twelfth round's `ESCAPED_HEAD` (256 bytes) and shared `ADDRESS_SIB` (2 KB); the twelfth round also shrank `CompactDecoder::legacy_decode` by 4.5 KB. A64 is unchanged.

The freestanding links of [`tools/verify.py`](../../tools/verify.py) at `e0316b6` take 2,046,976 bytes for `aarch64-unknown-none` and 1,909,864 for `x86_64-unknown-none` (against 2,042,744 and 1,907,760 at `8abf4e5`: +4,232 and +2,104 bytes).

## rustbox, after the SME decode round, 19 December 2026

Measured on `main` at `a7875e3` with rustc 1.100.1 and `CARGO_INCREMENTAL=0`. Record sizes and x86 probes are unchanged. Removing `CompactDecoder::scalable`, precomputing `sme::Form::indexed` and simplifying the SME recipe lookups shrank the A64 and combined probes by 1,296–1,344 bytes:

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 298,736 | 397,352 | 696,088 |
| x86 decode, format | 502,240 | 468,984 | 971,224 |
| x86 decode, format, encode, info, relocate | 650,336 | 645,408 | 1,295,744 |
| A64 decode | 173,600 | 47,408 | 221,008 |
| A64 decode, format | 356,688 | 116,504 | 473,192 |
| A64 decode, format, encode, info, relocate | 489,264 | 122,392 | 611,656 |
| Both families, everything | 1,108,224 | 764,160 | 1,872,384 |

The freestanding links of [`tools/verify.py`](../../tools/verify.py) at `a7875e3` take 2,045,752 bytes for `aarch64-unknown-none` (−1,224 bytes vs `e0316b6`) and 1,908,464 for `x86_64-unknown-none` (−1,400 bytes).

## rustbox, after the instruction-info round, 19 December 2026

Measured on `main` at `8d66567` with rustc 1.100.1 and `CARGO_INCREMENTAL=0`, using the same harness and probes. Record sizes are unchanged (`x86::Inst` 48 bytes, `arm::Inst` 32, `Mapping` 104).

### Peak stack per call

Bytes below the caller's frame, beyond an empty call (0 bytes). Against the twelfth-round table, peak stack dropped for A64 decoding (from the SME decode round) and slightly for x86 effects, encode and `op_info_for`:

| Entry point | Previous peak | `8d66567` peak | Reached by |
|---|---:|---:|---|
| `arm::CompactDecoder::decode_inst` | 1312 | 840 | prfb (8400c000) |
| `arm::CompactDecoder::read` | 1296 | 824 | prfb (8400c000) |
| `arm::Inst::to_instruction` | 2848 | 2808 | prfb (8400c000) |
| `arm::audit::audit` | 1776 | 1664 | ldtadd (19200400) |
| `arm::decode` | 2368 | 2328 | prfb (8400c000) |
| `arm::encode` | 2432 | 2392 | prfb (8400c000) |
| `x86::analyze (effects)` | 512 | 496 | 64-bit vprefetchnta (c5f81803) |
| `x86::encode` | 1408 | 1392 | 64-bit vprefetchnta (c5f81803) |
| `x86::op_info_for` | 7792 | 7776 | 64-bit vprefetchnta (c5f81803) |

Every other entry point (`arm::format_inst` 3,576, `format_into` 2,520–3,288, `x86::CompactDecoder::decode` 1,920, `decode_inst` 2,720, `x86::InstFormatter::format_bytes` 2,840, `x86::decode` 3,024, `relocate_owned` 5,944 on every stream) is unchanged.

### Code size

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 299,072 | 397,400 | 696,472 |
| x86 decode, format | 502,224 | 469,032 | 971,256 |
| x86 decode, format, encode, info, relocate | 650,064 | 645,456 | 1,295,520 |
| A64 decode | 173,600 | 47,408 | 221,008 |
| A64 decode, format | 356,688 | 116,504 | 473,192 |
| A64 decode, format, encode, info, relocate | 489,264 | 122,392 | 611,656 |
| Both families, everything | 1,107,952 | 764,208 | 1,872,160 |

Baseline probe: `.text` 246,931 bytes, read-only data 23,492 bytes. Making `effects::packed::{INDEX, EFFECTS}` `static` keeps a single copy across crates; the `x86 everything` and combined probes shrank by 224 bytes vs `a7875e3`. The freestanding links of [`tools/verify.py`](../../tools/verify.py) at `8d66567` take 2,046,360 bytes for `aarch64-unknown-none` (+608 bytes vs `a7875e3`, −616 vs `e0316b6`) and 1,913,504 for `x86_64-unknown-none` (+5,040 bytes vs `a7875e3`, from padding `EFFECTS` to 64×32-byte rows).

## rustbox, after the fast byte formatting round, 19 December 2026

Measured on `main` at `4c9f5cd` with rustc 1.100.1 and `CARGO_INCREMENTAL=0`, using the same harness and probes. Record sizes (`x86::Inst` 48 bytes, `arm::Inst` 32, `Mapping` 104) and every peak-stack reading (`x86::InstFormatter::format_bytes` 2,840 bytes, `format_into` 2,520–3,288, `arm::format_inst` 3,576, `x86::op_info_for` 7,776, `relocate_owned` 5,944) are unchanged from `8d66567`.

### Code size

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 299,072 | 397,400 | 696,472 |
| x86 decode, format | 503,376 | 473,208 | 976,584 |
| x86 decode, format, encode, info, relocate | 649,952 | 649,640 | 1,299,592 |
| A64 decode | 173,600 | 47,408 | 221,008 |
| A64 decode, format | 356,688 | 116,504 | 473,192 |
| A64 decode, format, encode, info, relocate | 489,264 | 122,392 | 611,656 |
| Both families, everything | 1,107,840 | 768,392 | 1,876,232 |

Baseline probe: `.text` 246,931 bytes, read-only data 23,492 bytes. Against `8d66567`, `.text` shrank by 112 bytes on the `x86 everything` and combined probes while the 512-entry `static PACKED: [u64; 512]` register table added 4,096 bytes (+88 bytes padding/metadata) to read-only data (+4,072 bytes total); `x86 decode` and all A64 probes are unchanged. The freestanding links of [`tools/verify.py`](../../tools/verify.py) at `4c9f5cd` take 2,045,368 bytes for `aarch64-unknown-none` (−992 bytes vs `8d66567`) and 1,914,016 for `x86_64-unknown-none` (+512 bytes).

## rustbox, after the thirteenth decode round, 19 December 2026

Measured on `main` at `6751731` with rustc 1.100.1 and `CARGO_INCREMENTAL=0`, using the same harness and probes. Record sizes are unchanged (`x86::Inst` 48 bytes, `arm::Inst` 32, `Mapping` 104).

### Peak stack per call

`x86::CompactDecoder::decode_inst` grew by 112 bytes (2,720 → 2,832, reached by `16-bit fiadd (de07)`) from `other_legacy_short`'s 16-byte buffer. `x86::CompactDecoder::decode` stayed at 1,920 bytes (now reached by `16-bit pshufb (0f3800ca)`). Every other entry point (`arm::CompactDecoder::decode_inst` 840, `read` 824, `arm::Inst::to_instruction` 2,808, `arm::audit::audit` 1,664, `arm::decode` 2,328, `arm::encode` 2,392, `arm::format_inst` 3,576, `format_into` 2,520–3,288, `x86::CompactDecoder::summary` 1,952, `x86::InstFormatter::format_bytes` 2,840, `x86::analyze` 496, `x86::decode` 3,024, `x86::encode` 1,392, `x86::op_info_for` 7,776, `relocate_owned` 5,944 on every stream) is unchanged from `4c9f5cd`.

### Code size

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 312,272 | 397,656 | 709,928 |
| x86 decode, format | 516,672 | 473,424 | 990,096 |
| x86 decode, format, encode, info, relocate | 663,344 | 649,856 | 1,313,200 |
| A64 decode | 173,600 | 47,408 | 221,008 |
| A64 decode, format | 356,688 | 116,504 | 473,192 |
| A64 decode, format, encode, info, relocate | 489,264 | 122,392 | 611,656 |
| Both families, everything | 1,121,232 | 768,608 | 1,889,840 |

Baseline probe: `.text` 246,931 bytes, read-only data 23,492 bytes. Against `4c9f5cd`, inlining the unrolled `Window::short` fixed-width copies and the short-tail fills in `other_inst` and `other_legacy_short` added 13,200 bytes of code and 256 bytes of read-only data to `x86 decode` (+13,456 bytes total), and +13,392 / +216 (+13,608 bytes total) to `x86 everything` and the combined probe; all A64 probes are unchanged. The freestanding links of [`tools/verify.py`](../../tools/verify.py) at `6751731` take 2,047,696 bytes for `aarch64-unknown-none` (+2,328 bytes vs `4c9f5cd`) and 1,909,880 for `x86_64-unknown-none` (−4,136 bytes).

## rustbox, after the stack-footprint round, 20 December 2026

Measured on `main` at `c7c688c` (merging `owner/a3-mxcsr-specs` and `owner/c7-stack`) with rustc 1.100.1 and `CARGO_INCREMENTAL=0`, keeping zero heap allocation in all `no_std` core and backend crates. The harness now also measures `x86::CompactDecoder::scan_lengths` (full stream and a 300-byte tail that exercises the padded-block path) and zero-heap `relocate` (with caller-owned buffers allocated outside the measured closure). Record sizes are unchanged (`x86::Inst` 48 bytes, `arm::Inst` 32, `Mapping` 104).

### Peak stack per call

Bytes below the caller's frame, beyond an empty call (0 bytes). A known 10,000-byte frame measures 10,016. Every entry point not listed below (`arm::CompactDecoder::decode_inst` 840, `read` 824, `arm::Inst::to_instruction` 2,808, `arm::audit::audit` 1,664, `arm::decode` 2,328, `arm::encode` 2,392, `format_into` 2,520–3,288, `x86::CompactDecoder::decode` 1,920, `decode_inst` 2,832, `summary` 1,952, `x86::InstFormatter::format_bytes` 2,840, `x86::analyze` 496, `x86::decode` 3,024, `x86::encode` 1,392) is unchanged from `6751731`.

| Entry point | Before (`b647ce2`) | After (`c7c688c`) | Delta | Reached by |
|---|---:|---:|---:|---|
| `x86::CompactDecoder::scan_lengths` (backend, holdout) | 10336 | 6752 | −3584 (−34.7%) | 103,117 / 120,891 insts |
| `x86::CompactDecoder::scan_lengths` (cpp) | 10320 | 6736 | −3584 (−34.7%) | 79,790 insts |
| `x86::CompactDecoder::scan_lengths` (mixed) | 8872 | 5288 | −3584 (−40.4%) | 282 insts |
| `x86::CompactDecoder::scan_lengths` (tail, 300 B) | 8872–8968 | 5288–5384 | −3584 (−40.0..−40.4%) | 57–94 insts |
| `x86::op_info_for` | 7776 | 6960 | −816 (−10.5%) | `64-bit undoc (62f2690872cb)` |
| `relocate_owned` (mixed) | 5944 | 3240 | −2704 (−45.5%) | 282 insts |
| `relocate_owned` (cpp, holdout) | 5944 | 3384 | −2560 (−43.1%) | 79,790 / 120,891 insts |
| `relocate_owned` (backend) | 5944 | 3968 | −1976 (−33.2%) | 103,117 insts |
| `relocate` (mixed) | 4216 | 3320 | −896 (−21.3%) | 282 insts |
| `relocate` (backend, cpp, holdout) | 4216 | 4128 | −88 (−2.1%) | 79,790–120,891 insts |
| `arm::format_inst` | 3576 | 3480 | −96 (−2.7%) | `fcpy (0550c000)` |

What changed:
* `backends/x86/src/read/compact/lengths.rs`: kept the flat `scan_chains` loop, narrowed `Trail.map` to `[u8; REACH]`, lowered `AHEAD = 255` and `STEPS = 256` (keeping `REACH = 1024`, `BLOCK = 1040`, halving each `Trail` by 1,792 bytes), and moved tail-block initialization into `#[cold] #[inline(never)] pad_block` via `Option::get_or_insert_with` so `scan_chains` avoids a second by-value `[u8; BLOCK]` temporary.
* `backends/x86/src/opinfo/{derive,sample}.rs`: outlined `sample::build`, `probe`, `probe_head`, `w_bit`, `length`, `prefixes`, `with_mods`, `address_selects`, `modes`, small property helpers and `build_samples` so `reg`/`mem` leave `derive::info`'s frame before probing, and switched `probe`/`probe_head` from full `x86::decode` to `CompactDecoder::decode`.
* `crates/layout/src/lib.rs`, `crates/disasm/src/{relocate,layout}.rs` and `crates/disasm/src/layout/{page,arm_veneer}.rs`: outlined `emit_group`, `promote_candidate`, the relocation decode helpers, `assemble_owned_with_pairs`, `page::check_entries` (guarded when `!self.groups && self.pairs.is_empty()`) and `arm_veneer::validate`, and reused one `scratch` slot across `settle`.
* `backends/arm/src/print.rs`: unified `listing`'s `Kind::Extended` and general fallback into one `#[inline(never)] listing_expanded` frame with a single `Instruction` local.

### Code size

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 312,272 | 397,656 | 709,928 |
| x86 decode, format | 516,672 | 473,424 | 990,096 |
| x86 decode, format, encode, info, relocate | 666,704 | 650,008 | 1,316,712 |
| A64 decode | 173,600 | 47,408 | 221,008 |
| A64 decode, format | 356,544 | 116,504 | 473,048 |
| A64 decode, format, encode, info, relocate | 489,200 | 122,392 | 611,592 |
| Both families, everything | 1,125,504 | 768,760 | 1,894,264 |

Baseline probe: `.text` 246,931 bytes, read-only data 23,492 bytes. Against `6751731`, `x86 decode` and `x86 decode, format` are unchanged, `A64 decode, format` shrank by 144 bytes, `A64 everything` shrank by 64 bytes, and `x86 everything` / combined grew by 3,512 / 4,424 bytes (3,360 / 4,272 text and 152 read-only data) from the outlined helpers in `opinfo` and `relocate` plus 8 bytes of read-only data from the settled MXCSR rules. The freestanding links of [`tools/verify.py`](../../tools/verify.py) at `c7c688c` take 2,047,816 bytes for `aarch64-unknown-none` (+120 bytes vs `6751731`) and 1,909,872 for `x86_64-unknown-none` (−8 bytes).

## rustbox, after the Arm 2026-03 ASL round, 20 December 2026

Measured on `main` at `beca49b` (merging `owner/b1b2-arm`) with rustc 1.100.1 and `CARGO_INCREMENTAL=0`. Record sizes (`x86::Inst` 48 bytes, `arm::Inst` 32, `Mapping` 104) and every measured peak stack frame (`arm::audit::audit` 1,664, `x86::CompactDecoder::scan_lengths` 5,288–6,752, `x86::op_info_for` 6,960, `relocate_owned` 3,240–3,968, `relocate` 3,320–4,128, `arm::format_inst` 3,480) are unchanged from `c7c688c`.

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 312,272 | 397,656 | 709,928 |
| x86 decode, format | 516,672 | 473,424 | 990,096 |
| x86 decode, format, encode, info, relocate | 666,704 | 650,008 | 1,316,712 |
| A64 decode | 173,600 | 47,408 | 221,008 |
| A64 decode, format | 356,544 | 116,504 | 473,048 |
| A64 decode, format, encode, info, relocate | 489,328 | 122,392 | 611,720 |
| Both families, everything | 1,125,632 | 768,760 | 1,894,392 |

Baseline probe: `.text` 246,931 bytes, read-only data 23,492 bytes. Against `c7c688c`, only `A64 everything` and the combined probe moved (+128 bytes `.text`, 0 read-only data). The freestanding links of [`tools/verify.py`](../../tools/verify.py) at `beca49b` take 2,047,720 bytes for `aarch64-unknown-none` (−96 bytes vs `c7c688c`) and 1,910,408 for `x86_64-unknown-none` (+536 bytes).

## rustbox, Varcha 0.2.0 and ABI 7, 20 December 2026

Measured on `main` at `495e7e8` (merging `owner/v02-unknowns`) with rustc 1.100.1 and `CARGO_INCREMENTAL=0`. Record sizes (`x86::Inst` 48 bytes, `x86::CompactInstruction` 48, `arm::Inst` 32, `arm::CompactInstruction` 40, `NativeRecord` 56, `NativeView` 48, `Summary` 40, `Snapshot` 88, `Instruction` 304, `Operand` 32, `Effects` 32, `Statement` 320, `Mapping` 104) and every measured peak stack frame (`arm::audit::audit` 1,664, `x86::CompactDecoder::scan_lengths` 5,288–6,752, `x86::op_info_for` 6,960, `relocate_owned` 3,240–3,968, `relocate` 3,320–4,128, `arm::format_inst` 3,480) are unchanged from `c7c688c` and `beca49b`.

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 312,272 | 397,656 | 709,928 |
| x86 decode, format | 516,672 | 473,424 | 990,096 |
| x86 decode, format, encode, info, relocate | 666,704 | 650,008 | 1,316,712 |
| A64 decode | 173,600 | 47,408 | 221,008 |
| A64 decode, format | 356,544 | 116,504 | 473,048 |
| A64 decode, format, encode, info, relocate | 489,536 | 122,392 | 611,928 |
| Both families, everything | 1,125,840 | 768,760 | 1,894,600 |

Baseline probe: `.text` 246,931 bytes, read-only data 23,492 bytes. Against `beca49b`, only `A64 everything` and the combined probe moved (+208 bytes `.text`, 0 read-only data). The freestanding links of [`tools/verify.py`](../../tools/verify.py) at `495e7e8` take 2,047,360 bytes for `aarch64-unknown-none` (−360 bytes vs `beca49b`) and 1,910,776 for `x86_64-unknown-none` (+368 bytes).

## rustbox, after LLVM 23.1.5 audit and 0.2.0 usability round, 20 December 2026

Measured on `main` at `8f51f0a` (merging `owner/x86-llvm23` and `owner/v02-usability`) with rustc 1.100.1 and `CARGO_INCREMENTAL=0`. Record sizes (`x86::Inst` 48 bytes, `x86::CompactInstruction` 48, `arm::Inst` 32, `arm::CompactInstruction` 40, `NativeRecord` 56, `NativeView` 48, `Summary` 40, `Snapshot` 88, `Instruction` 304, `Operand` 32, `Effects` 32, `Statement` 320, `Mapping` 104) and every measured peak stack frame (`arm::CompactDecoder::decode_inst` 840, `read` 824, `arm::Inst::to_instruction` 2,808, `arm::audit::audit` 1,664, `arm::decode` 2,328, `arm::encode` 2,392, `arm::format_inst` 3,480, `format_into` 2,520–3,288, `x86::CompactDecoder::decode` 1,920, `decode_inst` 2,832, `summary` 1,952, `x86::Inst::mnemonic` 592, `x86::Inst::to_instruction` 1,008, `x86::InstFormatter::format_bytes` 2,840, `x86::analyze` 496, `x86::decode` 3,024, `x86::encode` 1,392, `x86::op_info_for` 6,960, `x86::CompactDecoder::scan_lengths` 5,288–6,752 and tail 5,288–5,384, `relocate_owned` 3,240–3,968, `relocate` 3,320–4,128) are unchanged from `c7c688c`, `beca49b` and `495e7e8`.

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 312,272 | 397,656 | 709,928 |
| x86 decode, format | 516,672 | 473,424 | 990,096 |
| x86 decode, format, encode, info, relocate | 666,704 | 650,008 | 1,316,712 |
| A64 decode | 173,600 | 47,408 | 221,008 |
| A64 decode, format | 356,544 | 116,504 | 473,048 |
| A64 decode, format, encode, info, relocate | 489,136 | 122,392 | 611,528 |
| Both families, everything | 1,125,440 | 768,760 | 1,894,200 |

Baseline probe: `.text` 246,931 bytes, read-only data 23,492 bytes. Against `495e7e8`, only `A64 everything` and the combined probe moved (−400 bytes `.text`, 0 read-only data). The freestanding links of [`tools/verify.py`](../../tools/verify.py) at `8f51f0a` take 2,045,296 bytes for `aarch64-unknown-none` (−2,064 bytes vs `495e7e8`) and 1,910,320 for `x86_64-unknown-none` (−456 bytes).

## rustbox, after promoting Arm32 (A32/T32/Thumb-16) and CIL (ABI 8), 20 December 2026

Measured after promoting Arm A32/T32/Thumb-16 and CIL with A64 hot-path isolation (rustc 1.100.1, `CARGO_INCREMENTAL=0`). Record sizes are unchanged (`x86::Inst` 48 bytes, `x86::CompactInstruction` 48, `arm::Inst` 32, `arm::CompactInstruction` 40, `NativeRecord` 56, `NativeView` 48, `Summary` 40, `Snapshot` 88, `Instruction` 304, `Operand` 32, `Effects` 32, `Statement` 320, `Mapping` 104), with zero heap allocations. Peak stack frames: `arm::CompactDecoder::decode_inst` 872, `read` 840, `arm::Inst::to_instruction` 2,856, `arm::audit::audit` 1,664, `arm::decode` 2,328, `arm::encode` 2,392, `arm::format_inst` 3,496, `format_into` 2,536 (x86) / 3,272 (A64), `x86::CompactDecoder::decode` 1,920, `decode_inst` 2,832, `summary` 1,952, `x86::Inst::mnemonic` 592, `x86::Inst::to_instruction` 1,008, `x86::InstFormatter::format_bytes` 2,840, `x86::analyze` 496, `x86::decode` 3,024, `x86::encode` 1,392, `x86::op_info_for` 6,960, `x86::CompactDecoder::scan_lengths` 5,288–6,752 (tail 5,288–5,384), `relocate_owned` 4,952, `relocate` 4,152–4,304.

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 312,272 | 397,656 | 709,928 |
| x86 decode, format | 516,672 | 473,424 | 990,096 |
| x86 decode, format, encode, info, relocate | 666,592 | 650,008 | 1,316,600 |
| Arm decode (A64, A32, T32) | 287,280 | 67,848 | 355,128 |
| Arm decode, format | 512,704 | 140,224 | 652,928 |
| Arm decode, format, encode, info, relocate | 700,576 | 146,920 | 847,496 |
| x86 + Arm, everything | 1,337,056 | 793,488 | 2,130,544 |

Baseline probe: `.text` 246,931 bytes, read-only data 23,492 bytes. Freestanding links of [`tools/verify.py`](../../tools/verify.py) (which include x86, Arm and CIL) take 2,447,840 bytes for `aarch64-unknown-none` and 2,273,272 bytes for `x86_64-unknown-none`.

## rustbox, after CIL completion (PE reader, compact/Inst, block assembler, ABI 8 additive), 21 December 2026

Measured after merging `owner/cil-container` (`4018e1e`) and `owner/cil-records` (`bba5893`) and wiring the CIL facade and additive ABI 8 exports (rustc 1.100.1, `CARGO_INCREMENTAL=0`). Every measured record size (`x86::Inst` 48 bytes, `x86::CompactInstruction` 48, `arm::Inst` 32, `arm::CompactInstruction` 40, `NativeRecord` 56, `NativeView` 48, `Summary` 40, `Snapshot` 88, `Instruction` 304, `Operand` 32, `Effects` 32, `Statement` 320, `Mapping` 104) is unchanged, with zero heap allocations. Both new CIL records (`cil::CompactInstruction` and `cil::Inst`) are static-asserted at 32 bytes. Every measured peak stack frame is unchanged except `relocate` on the three large streams (`4,304 -> 4,320` bytes, +16 bytes). Freestanding links of [`tools/verify.py`](../../tools/verify.py) (x86, Arm and CIL) take 2,449,168 bytes for `aarch64-unknown-none` (+1,328 bytes) and 2,273,680 bytes for `x86_64-unknown-none` (+408 bytes).

## rustbox, after promoting EVM, Lua, CPython, WebAssembly and RISC-V (ABI 9), 22 December 2026

Measured after merging all five new backends, facade/layout/freestanding wiring, ABI 9 bindings, and Stage 3 fuzz fixes (`16b223a`, rustc 1.100.1, `CARGO_INCREMENTAL=0`, zero heap allocations). `benchmarks/footprint/src/main.rs` now reports all eight active targets: `x86::Inst` 48 bytes, `x86::CompactInstruction` 48, `arm::Inst` 32, `arm::CompactInstruction` 40, and **32 bytes each** for `cil`, `evm`, `lua`, `cpython`, `wasm` and `riscv` (`Inst` and `CompactInstruction`). Shared records are unchanged: `NativeRecord` 56, `NativeView` 48, `Summary` 40, `Snapshot` 88, `Instruction` 304, `Operand` 32, `Effects` 32, `Statement` 320, `Mapping` 104. Peak call stack frames stay within previous bounds (`arm::CompactDecoder::decode_inst` 872, `read` 840, `arm::Inst::to_instruction` 2,856, `arm::audit::audit` 1,664, `arm::decode` 2,328, `arm::encode` 2,392, `arm::format_inst` 3,496, `format_into (A64)` 3,256, `format_into (Fast/GAS/Intel)` 2,360, `x86::CompactDecoder::decode` 1,920, `decode_inst` 2,832, `summary` 1,952, `x86::Inst::mnemonic` 592, `x86::Inst::to_instruction` 1,008, `x86::InstFormatter::format_bytes` 2,680, `x86::analyze` 496, `x86::decode` 3,024, `x86::encode` 1,392, `x86::op_info_for` 6,960). Freestanding links (all eight active targets) are recorded by `tools/fullcheck.sh r26-five-backends-complete`.

## rustbox, after promoting MIPS and Power (ABI 10), 22 December 2026

Measured after merging `owner/mips` (`4e0dd92`), `owner/power` (`70b232a`), facade/layout/freestanding (`6851bbc`), ABI 10 bindings (`790f62d`) and fuzzing (`353dd16`, rustc 1.100.1, `CARGO_INCREMENTAL=0`, zero heap allocations). `benchmarks/footprint/src/main.rs` now reports all ten active targets: `x86::Inst` 48 bytes, `x86::CompactInstruction` 48, `arm::Inst` 32, `arm::CompactInstruction` 40, and **32 bytes each** for `mips`, `power`, `cil`, `evm`, `lua`, `cpython`, `wasm` and `riscv` (`Inst` and `CompactInstruction`). Shared records are unchanged: `NativeRecord` 56, `NativeView` 48, `Summary` 40, `Snapshot` 88, `Instruction` 304, `Operand` 32, `Effects` 32, `Statement` 320, `Mapping` 104. Peak call stack frames stay within previous bounds (`arm::CompactDecoder::decode_inst` 872, `read` 840, `arm::Inst::to_instruction` 2,856, `arm::audit::audit` 1,664, `arm::decode` 2,328, `arm::encode` 2,392, `arm::format_inst` 3,496, `format_into (A64)` 3,256, `format_into (Fast/GAS/Intel)` 2,520, `x86::CompactDecoder::decode` 1,920, `decode_inst` 2,832, `summary` 1,952, `x86::Inst::mnemonic` 592, `x86::Inst::to_instruction` 1,008, `x86::InstFormatter::format_bytes` 2,840, `x86::analyze` 496, `x86::decode` 3,024, `x86::encode` 1,392, `x86::op_info_for` 6,960, `x86::CompactDecoder::scan_lengths` 5,288–6,752, `relocate_owned` 5,168, `relocate` 4,160–4,848). Freestanding links (all ten active targets) are recorded by `tools/fullcheck.sh r27-mips-power-complete`.

## rustbox, after the editable `x86::decode` round, 23 December 2026

Measured after routing `x86::decode` through `CompactDecoder` + `Inst::into_analyzed` and removing the indirect call in `Decoder` (`rustc 1.100.1`, `CARGO_INCREMENTAL=0`, zero heap allocations). All record sizes are unchanged (`x86::Inst` 48 bytes, `x86::CompactInstruction` 48, `arm::Inst` 32, `arm::CompactInstruction` 40, and 32 bytes each for the other eight targets). Peak stack frames: `arm::CompactDecoder::decode_inst` 872, `read` 840, `x86::CompactDecoder::decode_inst` 2,832, `x86::CompactDecoder::decode` 1,920, `x86::CompactDecoder::summary` 1,952, `x86::Inst::mnemonic` 656 (+64), `x86::Inst::to_instruction` 1,040 (+32), `x86::analyze` 544 (+48), `x86::decode` 3,776 (+752, reached by `16-bit fiadd (de07)`, still below `scan_lengths` 5,288–6,752 and `op_info_for` 6,960), `x86::encode` 1,392, `x86::op_info_for` 6,960, `relocate_owned` 5,168, `relocate` 4,160–4,864.

| Use case | Code (.text) | Read-only data (.rodata + .data.rel.ro) | Total |
|---|---:|---:|---:|
| x86 decode | 315,040 | 398,288 | 713,328 |
| x86 decode, format | 520,256 | 474,064 | 994,320 |
| x86 decode, format, encode, info, relocate | 738,160 | 676,936 | 1,415,096 |
| A64 decode | 287,280 | 67,848 | 355,128 |
| A64 decode, format | 512,880 | 140,224 | 653,104 |
| A64 decode, format, encode, info, relocate | 702,560 | 147,160 | 849,720 |
| Both families, everything | 1,408,400 | 820,480 | 2,228,880 |

Baseline probe: `.text` 246,931 bytes, read-only data 23,492 bytes.

## rustbox, after the multi-ISA and VM fast-path round, 23 December 2026

Measured after the multi-ISA and VM decode/format fast-path round across `arm` (A32/T32), `mips`, `power`, `riscv`, `wasm`, `cil` and `lua` (`rustc 1.100.1`, `CARGO_INCREMENTAL=0`, zero heap allocations; full log in `target/isa-vm-opt/footprint.txt`). Every record size is unchanged: `x86::Inst` 48 bytes, `x86::CompactInstruction` 48, `arm::Inst` 32, `arm::CompactInstruction` 40, **32 bytes each** for `mips`, `power`, `cil`, `evm`, `lua`, `cpython`, `wasm` and `riscv` (`Inst` and `CompactInstruction`), `NativeRecord` 56, `NativeView` 48, `Summary` 40, `Snapshot` 88, `Instruction` 304, `Operand` 32, `Effects` 32, `Statement` 320, `Mapping` 104. Every measured peak stack frame is unchanged from the editable `x86::decode` round above: `arm::CompactDecoder::decode_inst` 872, `read` 840, `arm::Inst::to_instruction` 2,856, `arm::audit::audit` 1,664, `arm::decode` 2,328, `arm::encode` 2,392, `arm::format_inst` 3,496, `format_into (A64)` 3,256, `format_into (Fast/GAS/Intel)` 2,520, `x86::CompactDecoder::decode` 1,920, `decode_inst` 2,832, `summary` 1,952, `x86::Inst::mnemonic` 656, `x86::Inst::to_instruction` 1,040, `x86::InstFormatter::format_bytes` 2,840, `x86::analyze` 544, `x86::decode` 3,776, `x86::encode` 1,392, `x86::op_info_for` 6,960, `x86::CompactDecoder::scan_lengths` 5,288–6,752, `relocate_owned` 5,168, `relocate` 4,160–4,864. Freestanding links (`tools/fullcheck.sh r31-isa-vm-opt`, all ten active targets) take **3,654,416 bytes** for `aarch64-unknown-none` (+87,056 bytes vs `r30-x86-full-decode`'s 3,567,360) and **3,445,248 bytes** for `x86_64-unknown-none` (+76,528 bytes vs `r30-x86-full-decode`'s 3,368,720).

## rustbox, after beating yaxpeax across Arm32, MIPS, Power and RISC-V, 23 December 2026

Measured after merging the four table-driven recognizer and direct stack-buffered formatter branches (`owner/yaxpeax-arm32` `6d744a2`, `owner/yaxpeax-mips` `5136474`, `owner/yaxpeax-power` `d2f7b68`, `owner/fast-riscv` `3a1550d`), adding the `(u64, u64)` register-pair `read_subisa_packed` + `micro32_compact_fast` path in MIPS, and shrinking `mips::CompactDecoder` (`64 -> 40` bytes) and `power::CompactDecoder` (`56 -> 32` bytes) so `NativeDecoder` stays `48` bytes (`rustc 1.100.1`, `CARGO_INCREMENTAL=0`, zero heap allocations; full log in `target/yax-round/footprint.txt`). Every record size and every measured peak stack frame is unchanged from `r31-isa-vm-opt` above (`x86::Inst` 48 bytes, `x86::CompactInstruction` 48, `arm::Inst` 32, `arm::CompactInstruction` 40, **32 bytes each** for the other eight targets, `NativeDecoder` 48, `NativeView` 48, `NativeRecord` 56, `Summary` 40, `Snapshot` 88, `Instruction` 304, `Operand` 32, `Effects` 32, `Statement` 320, `Mapping` 104). Static assertions keep `CompactDecoder <= 40` bytes across `mips` (`40`), `power` (`32`), `riscv` (`40`) and `arm` (`40`). Freestanding links (`tools/fullcheck.sh r32-beat-yaxpeax`, all ten active targets) take **3,754,472 bytes** for `aarch64-unknown-none` (+100,056 bytes vs `r31-isa-vm-opt`'s 3,654,416) and **3,575,808 bytes** for `x86_64-unknown-none` (+130,560 bytes vs `r31-isa-vm-opt`'s 3,445,248).

## rustbox, after Wasm validate, Lua chunk and `CompactDecoder` parity, 25 December 2026

Measured at `r35-validate-chunk-and-decoder-parity` (`f20a9aa`, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`, zero heap allocations; full log in `target/r35-logs/footprint.txt`). Every backend's `CompactDecoder` is now static-asserted `<= 40` bytes and reported directly by `varcha-footprint`: `cil::CompactDecoder` `1` B, `wasm::CompactDecoder` `2` B, `evm::CompactDecoder` `4` B, `lua::CompactDecoder` `8` B (shrunk from `48` B via `(Dialect, tag: u8)`), `power::CompactDecoder` `32` B, and `x86`/`arm`/`mips`/`cpython`/`riscv::CompactDecoder` `40` B each. All instruction/shared record sizes (`x86::Inst` `48`, `x86::CompactInstruction` `48`, `arm::Inst` `32`, `arm::CompactInstruction` `40`, 8 other targets `32` each, `NativeDecoder` `48`, `NativeView` `48`, `NativeRecord` `56`, `Summary` `40`, `Snapshot` `88`, `Instruction` `304`, `Operand` `32`, `Effects` `32`, `Statement` `320`, `Mapping` `104`) and every measured peak stack frame (`arm::CompactDecoder::decode_inst` `872`, `read` `840`, `arm::Inst::to_instruction` `2,856`, `arm::audit::audit` `1,664`, `arm::decode` `2,328`, `arm::encode` `2,392`, `arm::format_inst` `3,496`, `format_into (A64)` `3,256`, `format_into (Fast/GAS/Intel)` `2,520`, `x86::CompactDecoder::decode` `1,920`, `decode_inst` `2,832`, `summary` `1,952`, `x86::Inst::mnemonic` `656`, `x86::Inst::to_instruction` `1,040`, `x86::InstFormatter::format_bytes` `2,840`, `x86::analyze` `544`, `x86::decode` `3,776`, `x86::encode` `1,392`, `x86::op_info_for` `6,960`, `scan_lengths` `5,288–6,752` / tail `5,288–5,384`, `relocate_owned` `5,168`, `relocate` `4,160–4,864`) are unchanged from `r32-beat-yaxpeax`. Freestanding links (`tools/fullcheck.sh r35-validate-chunk-and-decoder-parity`, all ten active targets) take **3,767,376 bytes** for `aarch64-unknown-none` (+288 B vs `r34`'s `3,767,088`, +12,904 B vs `r32`) and **3,581,824 bytes** for `x86_64-unknown-none` (−616 B vs `r34`'s `3,582,440`, +6,016 B vs `r32`).

## rustbox, after trait, native view, and Python parity, 25 December 2026

Measured at `r36-trait-native-and-python-parity` (`d462dc0`, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`, zero heap allocations; full log in `target/r36-logs/footprint.txt`). Every instruction record size (`x86::Inst` `48`, `x86::CompactInstruction` `48`, `arm::Inst` `32`, `arm::CompactInstruction` `40`, 8 other targets `32` each), every `CompactDecoder` size (`cil` `1`, `wasm` `2`, `evm` `4`, `lua` `8`, `power` `32`, `x86`/`arm`/`mips`/`cpython`/`riscv` `40` B), every shared record size (`NativeDecoder` `48`, `NativeView` `48`, `NativeRecord` `56`, `Summary` `40`, `Snapshot` `88`, `Instruction` `304`, `Operand` `32`, `Effects` `32`, `Statement` `320`, `Mapping` `104`), and every measured peak stack frame are unchanged from `r35-validate-chunk-and-decoder-parity`. Freestanding links (`tools/fullcheck.sh r36-trait-native-and-python-parity`, all ten active targets) take **3,764,016 bytes** for `aarch64-unknown-none` (−3,360 B vs `r35`'s `3,767,376`) and **3,578,504 bytes** for `x86_64-unknown-none` (−3,320 B vs `r35`'s `3,581,824`).

## rustbox, after owned-record speed and C++17 parity, 25 December 2026

Measured at `r37-owned-record-speed-and-cpp-parity` (`a1dfb61`, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`, zero heap allocations; full log in `target/r37-logs/footprint-r37.txt`). Every instruction record size (`x86::Inst` `48`, `x86::CompactInstruction` `48`, `arm::Inst` `32`, `arm::CompactInstruction` `40`, 8 other targets `32` each), every `CompactDecoder` size (`cil` `1`, `wasm` `2`, `evm` `4`, `lua` `8`, `power` `32`, `x86`/`arm`/`mips`/`cpython`/`riscv` `40` B), and every shared record size (`NativeDecoder` `48`, `NativeView` `48`, `NativeRecord` `56`, `Summary` `40`, `Snapshot` `88`, `Instruction` `304`, `Operand` `32`, `Effects` `32`, `Statement` `320`, `Mapping` `104`) are unchanged from `r36`. Measured per-call peak stacks (`varcha-footprint --features stack --bin varcha-footprint`): `arm::CompactDecoder::decode_inst` **`840`** (−32 B), `read` `840`, `arm::Inst::to_instruction` `2,856`, `arm::audit::audit` `1,664`, `arm::decode` `2,328`, `arm::encode` `2,392`, `arm::format_inst` `3,496`, `format_into (A64)` `3,256`, `format_into (Fast/GAS/Intel)` `2,360`, `x86::CompactDecoder::decode` `1,920`, `decode_inst` `2,832`, `summary` `1,952`, `x86::Inst::mnemonic` `656`, `x86::Inst::to_instruction` `1,040`, `x86::InstFormatter::format_bytes` `2,680`, `x86::analyze` `544`, `x86::decode` `3,776`, `x86::encode` `1,392`, `x86::op_info_for` `6,960`. Freestanding links (`tools/fullcheck.sh r37-owned-record-speed-and-cpp-parity`, all ten active targets) shrank to **3,747,104 bytes** for `aarch64-unknown-none` (**−16,912 B** vs `r36`'s `3,764,016`) and **3,559,152 bytes** for `x86_64-unknown-none` (**−19,352 B** vs `r36`'s `3,578,504`).

## rustbox, after pre-1.0 Rust API normalization, 25 December 2026

Measured at `r38-api-normalization` (`c9efdcf` + `9b31b8d`, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`, zero heap allocations; full log in `target/r38-logs/footprint-r38.txt`). Every instruction record size (`x86::Inst` `48`, `x86::CompactInstruction` `48`, `arm::Inst` `32`, `arm::CompactInstruction` `40`, 8 other targets `32` each), every `CompactDecoder` size (`cil` `1`, `wasm` `2`, `evm` `4`, `lua` `8`, `power` `32`, `x86`/`arm`/`mips`/`cpython`/`riscv` `40` B), and every shared record size (`NativeDecoder` `48`, `NativeView` `48`, `NativeRecord` `56`, `Summary` `40`, `Snapshot` `88`, `Instruction` `304`, `Operand` `32`, `Effects` `32`, `Statement` `320`, `Mapping` `104`) are unchanged from `r37`. Measured per-call peak stacks (`varcha-footprint --features stack --bin varcha-footprint`): `arm::CompactDecoder::decode_inst` `840`, `read` `840`, `arm::Inst::to_instruction` `2,856`, `arm::audit::audit` `1,664`, `arm::decode` `2,328`, `arm::encode` `2,392`, `arm::format_inst` `3,496`, `format_into (A64)` `3,256`, `format_into (Fast/GAS/Intel)` `2,520`, `x86::CompactDecoder::decode` `1,920`, `decode_inst` `2,832`, `summary` `1,952`, `x86::Inst::mnemonic` `656`, `x86::Inst::to_instruction` `1,040`, `x86::InstFormatter::format_bytes` `2,840`, `x86::analyze` `544`, `x86::decode` `3,776`, `x86::encode` `1,392`, `x86::op_info_for` `6,960`, `scan_lengths` `5,288–6,752` (tail `5,288–5,384`), `relocate_owned` `5,168`, `relocate` `4,160–4,880`. Freestanding links (`tools/fullcheck.sh r38-api-normalization`, all ten active targets) shrank to **3,733,656 bytes** for `aarch64-unknown-none` (**−13,448 B** vs `r37`'s `3,747,104`) and **3,545,728 bytes** for `x86_64-unknown-none` (**−13,424 B** vs `r37`'s `3,559,152`).
