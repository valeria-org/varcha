# Stream decode comparisons

All **10 active backends (`1..=10`)** are benchmarked on `rustbox` (Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1`, `CARGO_INCREMENTAL=0`, P-core `nice -20`) against external disassemblers:

| Backend | Benchmark suite | External references | Highlight (`varcha` / reference, lower is faster) |
| --- | --- | --- | --- |
| **x86** (16/32/64-bit) | [inst](inst/README.md), [X86](X86.md), [c4](c4/README.md), [zydis](zydis/README.md), [x86-native](x86-native/RESULTS.md) | iced, yaxpeax-x86, Zydis 5.0.0, Capstone 6, LLVM 21 | Gates **C1–C4, C6 Pass**: `inst-next` `3.13–9.83` ns (`≤ 0.897×` iced at `c7c688c`; `≤ 0.908×` / `0.912×` max at load `110`); `scan_lengths` `2.07–3.83` ns (`≤ 0.716×` iced); editable `full` **34–50% faster** (`47.68–61.85` ns on all 18 streams); `format-fast-bytes` `0.40–0.54×` iced; C batch `0.815–1.035×` Rust `inst` |
| **Arm A64** | [arm/c5](arm/c5/README.md), [arm/native](arm/native/README.md) | fARM64, Capstone 6, LLVM 21 | Gate **C5 Pass**: `compact` `2.80–28.09` ns (`0.502–0.875×` fARM64 at ABI 10; `r32` 3-run median max `0.872×` / `0.858×` / `0.822×`), `record+print` `23.48–83.51` ns (`0.532–0.830×` `farm+print`, `0.140–0.281×` LLVM 21, `0.06–0.20×` Capstone 6 `336.89–499.11` ns) |
| **Arm A32 / T32** | [isa](isa/README.md) | `yaxpeax-arm 0.5.0`, Capstone 6, LLVM 21 | `compact` `11.92–49.59` ns (**0.354–0.821×** `yaxpeax-arm`); `record+print` `38.88–186.29` ns (**0.427–0.675×** `yaxpeax-arm`, **0.10–0.41×** Capstone 6 `iter`, **0.15–0.53×** LLVM 21) |
| **MIPS** (R2/R6, micro, 16e2) | [isa](isa/README.md) | `yaxpeax-mips 0.1.0`, Capstone 6, LLVM 21 | `compact` `3.97–33.98` ns (**0.724×** `yaxpeax-mips`); `record+print` `29.60–127.84` ns (**0.533×** `yaxpeax-mips`, **0.07–0.39×** Capstone 6 `iter`, **0.09–0.29×** LLVM 21, delay-slot state threaded) |
| **Power** (LE, BE VSX, P10) | [isa](isa/README.md) | `yaxpeax-power 0.1.0`, Capstone 6, LLVM 21 | `compact` `13.49–14.90` ns (**0.620–0.636×** `yaxpeax-power`); `record+print` `47.10–48.43` ns (**0.677–0.683×** `yaxpeax-power`, **0.09–0.11×** Capstone 6 `iter`, **0.15–0.17×** LLVM 21) |
| **RISC-V** (RV32/64 GC/IMAC) | [isa](isa/README.md) | `raki 1.3.2`, `riscv-decode 0.2.3`, Capstone 6, LLVM 21 | `compact` `7.44–12.84` ns (**0.173–0.209×** `raki`, **0.404×** `riscv-decode`); `record+print` `37.27–43.58` ns (**0.432–0.453×** `raki`, **0.09–0.10×** Capstone 6 `iter`, **0.11–0.12×** LLVM 21) |
| **EVM** (contract, Osaka grid) | [vm](vm/README.md) | `evm-disassembler 0.6.0`, Capstone 6 | `compact` `2.42–2.43` ns (**0.17–0.23×** `evm-disassembler`, `1,807–2,017` MB/s); `inst+print` `64.00–74.22` ns (**0.48–0.49×** `evm-disassembler+fmt`, **0.70–0.73×** Capstone 6 `iter`) |
| **WebAssembly** (MVP, SIMD, GC/EH) | [vm](vm/README.md) | `wasmparser 0.261.0`, `fWASM 0.1.1`, LLVM 21 | `compact` `6.17–7.13` ns (**0.41–0.67×** `wasmparser-read`, **0.30–0.48×** `fWASM-decode`, `296–720` MB/s); `validate` `8.86` vs `5.68` ns/op (zero heap) |
| **CIL** (ECMA, Mono, CoreLib) | [vm](vm/README.md) | `fNET 0.1.0`, `cildec 0.1.0` | `compact` `8.21–15.93` ns (**0.52–0.59×** `fNET`, **0.56–0.65×** `cildec` on ECMA-335 & 627k-insn `.NET 10` CoreLib); PE walk `11.61` vs `13.79` ns/insn (**0.84×** `cildec`) |
| **Lua / LuaJIT** (5.1/5.4, JIT) | [vm](vm/README.md) | `fLUA 0.1.0` | `compact` `1.73–1.96` ns (**0.15–0.19×** `fLUA-decode`, `1,946–2,205` MB/s); `inst+print` `45.04–46.72` ns (**0.32–0.60×** `fLUA-decode+print` on all 4 dialects) |
| **CPython** (3.11.16, 3.12.14) | [vm](vm/README.md) | Live CPython `dis.get_instructions` / `_unpack_opargs` | `ctypes va_cpython_decode` `43.97–46.37` ns/insn (**24.9–26.6× faster** than `dis.get_instructions` `1,094–1,235` ns); Rust `compact` `15.51–16.79` ns/insn |

Current x86 standings lead [inst/README.md](inst/README.md#current-standing-on-rustbox), [X86.md](X86.md#current-standing-on-rustbox), [c4/README.md](c4/README.md#current-standing-on-rustbox) and [zydis/README.md](zydis/README.md#current-standing-on-rustbox-gates-c4-and-c6); Arm A64 leads [arm/c5/README.md](arm/c5/README.md#current-standing-on-rustbox); the other 8 backends live in [isa/README.md](isa/README.md#pinned-p-core-results-rustbox-23-december-2026) and [vm/README.md](vm/README.md#pinned-p-core-results-rustbox-23-december-2026); record sizes, stack depth and freestanding link sizes live in [footprint/README.md](footprint/README.md). [Runtime selection and reusable batches](native/README.md) compare the shared compact and typed Rust paths. Historical Windows snapshots remain in [comparison/COMPACT.md](comparison/COMPACT.md), [stages/results/README.md](stages/results/README.md), [stages/results/amd64/README.md](stages/results/amd64/README.md), [arm/README.md](arm/README.md) and [comparison/sdk-fields/README.md](comparison/sdk-fields/README.md).

## Historical baseline

> **Day-0 Windows baseline (13 December 2026).** The tables below predate compact records, packed `Inst` decoders and the `rustbox` P-core suites above, and are retained purely as history.

The tables below predate the active 10-target `rustbox` suites above and are retained as history from 13 December 2026 on Windows x64.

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
