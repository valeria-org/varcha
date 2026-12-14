# Stream decode comparison

[Runtime selection and reusable batches](native/README.md) compare the shared compact and typed Rust paths on the supported architectures.

See the latest [AMD64](stages/results/amd64/README.md) and [Arm](arm/README.md) measurements, the initial [compact x86 comparison](comparison/COMPACT.md) and [stage measurements](stages/results/README.md).

[Native x86 field scans](comparison/sdk-fields/README.md) compare C and C++17 summaries, physical field offsets and full instruction details on 19 streams in all three modes.

## Historical baseline

The tables below predate the current release scope. Their results for [disabled backends](../WIP.md) are historical only. The current Rust and Python harnesses run x86 and A64.

Measured on 13 December 2026 on an Intel Core i5-9600KF, Windows x64, rustc 1.100.1, Cargo release builds. The [raw CSV](results.csv) records a 64-bit FNV-1a hash of each byte stream. Lower times are faster. This is a local diagnostic run on a shared machine without CPU pinning. Timings can vary with other workloads.

| Input | Bytes | Instructions | Varcha ns/instruction | Reference ns/instruction |
|---|---:|---:|---:|---:|
| x86-64 integer sequence · iced | 106,496 | 40,960 | 179.50 | 8.50 |
| A64 integer and branch · fARM64 | 81,920 | 20,480 | 36.98 | 11.80 |
| CIL arithmetic · fNET | 36,864 | 32,768 | 40.62 | 10.44 |
| MIPS32 LE · fMIPS | 81,920 | 20,480 | 47.14 | 160.68 |
| PowerPC64 BE · fPPC | 65,536 | 16,384 | 23.08 | 573.28 |
| Lua 5.1 · fLUA | 65,536 | 16,384 | 43.18 | 12.13 |
| x86-64 scalar ADD addressing · iced | 36,681 | 6,098 | 175.27 | 10.80 |
| x86-64 EVEX map 0F · iced | 30,708 | 4,665 | 367.83 | 16.30 |
| x86-64 EVEX map 0F38 · iced | 38,229 | 5,867 | 367.95 | 16.64 |
| x86-64 EVEX map 0F3A · iced | 11,568 | 1,555 | 385.14 | 17.23 |
| x86-64 EVEX map 5 · iced | 5,931 | 922 | 357.40 | 16.52 |
| x86-64 EVEX map 6 · iced | 6,114 | 948 | 358.47 | 19.51 |
| x86-64 x87 and WAIT fixtures · iced | 1,507 | 514 | 168.08 | 9.42 |
| x86-64 hints and lock elision · iced | 61,952 | 12,096 | 274.44 | 16.76 |
| CIL runtime method streams · fNET | 160,239 | 66,130 | 43.37 | 16.78 |
| A64 scalar FP · fARM64 | 65,536 | 16,384 | 34.38 | 15.23 |
| MIPS32 LE scalar FP · fMIPS | 65,536 | 16,384 | 52.10 | 743.77 |
| PowerPC64 BE scalar FP · fPPC | 65,536 | 16,384 | 37.89 | 3307.24 |

For a separate [x86 comparison with iced and yaxpeax](X86.md), see the compiler-produced workload, coverage accounting and timings with and without link-time optimization. The [x86 C API results](x86-native/RESULTS.md) compare listing and record costs against Zydis, Capstone and LLVM.

## What was measured

The [harness](comparison/src/main.rs) used the Varcha public decoder with the targets available at the time, without the format or encode features. Each consumer visits all instruction boundaries and consumes a numeric form ID. It verifies all end offsets between the two engines, including the final offset, before timing. Each sample checks the total record count and consumes a checksum. The table reports the median of nine samples per engine. Each sample decodes 32 complete buffers and the order alternates. The two libraries can compute different amounts of additional internal detail.

Both engines consumed every byte of each timed stream. The first six streams and the last three FP streams repeat short examples 4,096 times. The integer sequence is a linear byte stream. Its short branch targets the second byte of an XOR, and no control flow is followed. They cannot establish general throughput. The seventh stream contains every scalar ADD row of the pinned MemoryTest64 file. The 64-bit EVEX streams cover all 13,957 eligible non-option fixtures across five maps. The 4,665 map 0F records include 16 conversions with a documented rounding difference. Both engines consume identical bytes and instruction boundaries. The harness asserts each map count before timing. The x87 stream includes all 514 eligible x87 and WAIT fixtures in 64-bit mode. The hints stream repeats 113 valid hint-space rows and all 265 XACQUIRE or XRELEASE rows from the same two 64-bit files 32 times. The independent selection uses opcode bytes for hint slots and reference tags for lock elision. The harness checks the corresponding classifications before timing. It excludes invalid LOCK forms because the two decoders have different default policies. The CIL method stream concatenates 3,056 method bodies from six PEReader fixture sets with separate raw prefix records. It measures instruction boundaries and IDs, leaving method framing, metadata and the separate operand checks outside the timer. These measurements omit printing, editing, language bindings, block movement and any additional queries. The full Varcha x86 decoder computes effects on every successful decode.

The separate [three-way harness](comparison/src/three_way.rs) also measures the cost of retaining the instruction record and the compact Varcha scan path. The favorable MIPS and Power loops need more representative inputs before extrapolating. No speed claim is made for Capstone or Zydis.

## Historical Python stream measurements

[The Python comparison](bindings.py) used an isolated installation of the Windows x64 wheel on CPython 3.11.9. The same three example loops repeat 1,024 times. The check compares byte offsets, lengths, IPs, advances, form IDs, flow and availability before timing. Each column gives median nanoseconds per instruction over nine passes, rotating their order. Each pass includes decoder construction and consumes a checksum of the form IDs. See the [raw measurements](bindings.csv) for byte hashes.

| Target | Bytes | Instructions | Iteration | Batch of 64 | Scan of 64 |
|---|---:|---:|---:|---:|---:|
| X86 | 26,624 | 10,240 | 19762.90 | 11257.94 | 1898.53 |
| ARM | 20,480 | 5,120 | 19840.76 | 12022.40 | 1749.22 |
| CIL | 9,216 | 8,192 | 15926.31 | 8062.21 | 1800.27 |

Iteration and batch return full snapshots, including effects and copied payloads. Scan returns index entries and omits operands, effects, mnemonics and source bytes. These measurements include Python allocation, iteration and the language boundary. They cannot isolate the cost of the native call. Run `python -I benchmarks/bindings.py` from the source root using the interpreter with the wheel installed.

## Reproduce the active comparisons

The [direct 0F, 0F38, map 5 and map 6 checks](comparison/MAP38.md) and [0F3A checks](comparison/src/bin/check_map3a.rs) use separate executables. They share the comparison feature named `map38-check`. The 0F3A program checks 382 distinct form IDs and reports fixture and field-sweep counts separately. The reference client deliberately has a separate Cargo workspace and lockfile. Only this optional client builds the other libraries. Place the reference checkouts beside Varcha. Source revisions at measurement time were iced `eb021de2c929`, fARM64 `3cf05d4d9399`, fNET `0a846ea4afda`, fMIPS `4913ed8fa3af`, fPPC `5a6781e74c1e` and fLUA `83cef2a72d50`. The iced comparison needs its own `lazy_static` dependency available. From Varcha run the following with the external comparison dependency cached.

```sh
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --bin varcha-comparison
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_map3a
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_map38
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_evex0f
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_fp16
```

Use `python tools/references.py --help` for optional x86 and A64 checks. Select `--llvm` for LLVM MC and the matching fixture paths for each target. Inspect unsupported and skipped counts even when a program succeeds. The [coverage report](../STATUS.md) distinguishes these from supported cases.
