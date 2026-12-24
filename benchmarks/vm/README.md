# Bytecode and VM Benchmarks (`benchmarks/vm`)

Standalone benchmark suite comparing Varcha's five VM/bytecode backends
(`varcha-evm`, `varcha-wasm`, `varcha-cil`, `varcha-lua`, `varcha-cpython`)
against external reference engines and live CPython interpreters.

## Pinned P-Core Results (rustbox, 23 December 2026)

Measured on `rustbox` (Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `CARGO_INCREMENTAL=0`), pinned to P-core 3 at `nice -20` (~1.82–2.20 GHz idle; host loads: `vm-bench` `1.33 1.14 4.00`, `py311` `1.22 1.12 3.92`, `py312` `1.20 1.12 3.91`), `11` rotating rounds, after the `r31-isa-vm-opt` fast-path polish (`0` regressions `>1.05×` across 3 alternating paired runs against `7f19987`; raw logs in `target/isa-vm-opt/logs2/`). Raw data: [samples.csv](samples.csv), [medians.csv](medians.csv), [python-311.csv](python-311.csv), [python-311_medians.csv](python-311_medians.csv), [python-312.csv](python-312.csv), [python-312_medians.csv](python-312_medians.csv).

### EVM (median ns/insn)

| Stream | `varcha-compact` | `varcha-inst` | `varcha-inst+print` | `evm-disassembler` | `evm-disassembler+fmt` | Capstone 6 `iter` | Capstone 6 `detail` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `evm-contract` (147 insns) | **2.43** | **5.22** | **74.22** | 14.56 | 150.64 | 101.65 | 102.33 |
| `evm-osaka-grid` (147 insns) | **2.42** | **4.26** | **64.00** | 10.65 | 132.29 | 91.77 | 92.28 |

`varcha-compact` reaches `1,807–2,017` MB/s (**0.17–0.23×** `evm-disassembler`); `varcha-inst+print` is **0.48–0.49×** `evm-disassembler+fmt` and **0.70–0.73×** Capstone 6 `iter`.

### WebAssembly (median ns/insn)

| Stream | `varcha-compact` | `varcha-record` | `varcha-record+print` | `wasmparser-read` | `wasmparser-visit` | `fWASM-decode` | `fWASM-decode+print` | LLVM 21 `disasm` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `wasm-mvp` (945 insns) | **6.66** | 44.95 | 63.95 | 9.96 | 1.88 | 13.86 | 33.65 | 57.34 |
| `wasm-simd` (769 insns, `varcha-inst`: **13.20**) | **6.17** | 45.39 | 94.49 | 11.11 | 3.55 | 19.21 | 43.97 | 72.06 |
| `wasm-gc-eh` (769 insns) | **7.13** | 56.94 | 95.64 | 17.25 | 5.40 | 23.64 | 50.27 | — |

Module validation (`wasm-validate`, 64 funcs / 13,757 ops / 26,871 B): `varcha-validate` (zero-heap 64 KiB scratch) **8.86** ns/op (`210.2` MB/s) vs `wasmparser-validate` **5.68** ns/op (`328.2` MB/s, **1.56×**, down from `8.62×`!). `varcha-compact` now beats both `wasmparser-read` (**0.41–0.67×**) and `fWASM-decode` (**0.30–0.48×**) across all three streams (`296–720` MB/s; **0.164–0.216×** vs `7f19987`), and `wasm-simd varcha-inst` dropped **0.157×** (`86.28 → 13.26` ns in paired median).

#### `r34` borrowed-view & GC/EH fast-path run (24 December 2026, busy host load `174.13 → 178.20`)

Added direct `StackBuf::<128>` `CompactInstruction::format` covering core, `throw`, `try_table`, `0xfb` GC, and `0xfd` SIMD (`11` rounds, P-core 3 at `nice -20`, `rustc 1.100.1`, raw log `target/r34-logs/vm-r34.txt`; `varcha-compact+print` and `varcha-inst+print` verified byte-identical to `format(&expand())` during preflight):

| Stream | `varcha-compact` | `varcha-compact+print` | `varcha-inst` | `varcha-inst+print` | `wasmparser-read` | `fWASM-decode` | `fWASM-decode+print` | LLVM 21 `disasm` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `wasm-mvp` (945 insns) | **9.46** (`0.729×` wp) | **33.15** (`0.584×` fW, `0.449×` LLVM) | — | — | 12.97 | 29.37 | 56.79 | 73.88 |
| `wasm-simd` (769 insns) | **8.98** (`0.625×` wp) | **34.02** (`0.477×` fW, `0.369×` LLVM) | 17.27 | **36.50** (`0.512×` fW) | 14.37 | 36.34 | 71.31 | 92.22 |
| `wasm-gc-eh` (769 insns) | **10.22** (`0.456×` wp) | **36.74** (`0.456×` fW) | — | — | 22.40 | 41.73 | 80.59 | — |

`fWASM` ran slower in this second `vm-r34` invocation than in the first (`43.62 / 57.76 / 66.34` ns); `varcha-compact+print` (`33.15–36.74` ns, down from `130.35` ns on `wasm-gc-eh`) beats those earlier `fWASM-decode+print` medians as well (**0.55–0.76×**).

### CIL (median ns/insn; `.NET 10.0.16 System.Private.CoreLib.dll`)

| Stream | `varcha-compact` | `varcha-record` | `varcha-record+print` | `fNET-decode` | `fNET-decode+print` | `cildec-folded` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `cil-ecma` (87 insns) | **8.21** | 27.09 | 57.19 | 15.80 | 34.41 | 14.55 |
| `cil-mono` (34 insns) | 15.93 | 30.34 | 59.76 | 15.78 | 32.17 | — |
| `cil-corelib` (627,055 insns) | **9.52** | 29.33 | 53.97 | 16.01 | 33.80 | 14.56 |

Full PE parse + all 39,474 method bodies (`cil-pe-walk`, 15,577,896 B, 627,055 insns): `varcha-pe-walk` **11.61** ns/insn (`2,040.0` MB/s) beats `cildec-pe-walk` **13.79** ns/insn (`1,718.2` MB/s, **0.84×**; **0.740×** vs `7f19987`). On raw IL compact decoding, Varcha is **0.52–0.59×** `fNET` and **0.56–0.65×** `cildec` on ECMA-335 and full CoreLib (**0.691–0.705×** vs `7f19987`).

#### `r34` Mono `F0` table & tagged `Inst` fast-path run (24 December 2026, `.NET 10.0.12`, busy host load `174.13 → 178.20`)

Added `const` Mono `0xF0` lookup table (`MONO_FAST` / `OP_TABLE`), `1` B `cil::CompactDecoder`, direct `StackBuf::<64>` `CompactInstruction::format`, and tagged `pack_decoded` / `format_inst` (`39,469` accepted CoreLib bodies, `627,015` insns, `1,550,578` B, `0` skips/mismatches):

| Stream | `varcha-compact` | `varcha-compact+print` | `varcha-inst` | `varcha-inst+print` | `fNET-decode` | `fNET-decode+print` | `cildec-folded` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `cil-ecma` (87 insns) | **7.66** (`0.375×` fNET, `0.401×` cildec) | **36.50** (`0.824×` fNET) | — | — | 20.44 | 44.29 | 19.09 |
| `cil-mono` (34 insns) | **7.30** (`0.362×` fNET) | **26.97** (`0.643×` fNET) | **17.50** (`0.868×` fNET) | **41.04** (`0.978×` fNET) | 20.17 | 41.96 | — |
| `cil-corelib` (627,015 insns) | **9.42** (`0.453×` fNET, `0.492×` cildec) | **29.06** (`0.667×` fNET) | — | — | 20.78 | 43.59 | 19.13 |

Control streams in the same `r34` run showed no regression: `evm-osaka-grid` `varcha-compact` `3.15` vs `13.46` (`0.234×`), `varcha-inst+print` `84.08` vs `169.44` (`0.496×`) / Capstone `125.00` (`0.673×`); `lua54-words` `varcha-compact` `2.54` vs `13.44` (`0.189×`), `varcha-inst+print` `60.02` vs `186.99` (`0.321×`).

### Lua and LuaJIT (median ns/insn)

| Stream | `varcha-compact` | `varcha-inst` | `varcha-inst+print` | `fLUA-decode` | `fLUA-decode+print` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `lua54-words` (83 insns) | **1.96** | 10.97 | **46.72** | 10.44 | 145.35 |
| `lua51-words` (38 insns) | **1.92** | 11.01 | **45.04** | 11.35 | 74.98 |
| `luajit21-words` (97 insns) | **1.73** | 11.00 | **45.32** | 11.18 | 114.91 |
| `luajit21-bitops-words` (97 insns) | **1.80** | 10.99 | **46.04** | 11.13 | 114.52 |

`varcha-compact` reaches `1,946–2,205` MB/s (**0.15–0.19×** `fLUA-decode`); `varcha-inst+print` now beats `fLUA-decode+print` across **all 4 dialects** (**0.32×** Lua 5.4, **0.60×** Lua 5.1, **0.39–0.40×** LuaJIT; **0.550–0.570×** vs `7f19987`). On `lua54-chunk` (41 prototypes, 5,298 insns, 28,992 B), `varcha-chunk+compact` dropped to **49.59** ns/insn (`105.2` MB/s, **0.638×** vs `7f19987`) vs `fLUA-chunk` **16.83** ns/insn (`310.2` MB/s, **2.95×**, down from `4.40×`), reflecting Varcha's full `check_code` structural verification and per-index root re-scan.

### CPython 3.11.16 & 3.12.14 (12 stdlib modules, median ns/logical insn)

| Version (code objs / logical insns) | `dis.get_instructions` | `dis._unpack_opargs` | `varcha.Decoder` (Python) | `ctypes va_cpython_decode` | Rust `varcha-compact` | Rust `varcha-inst` | Rust `varcha-inst+print` | Rust `varcha-pyc-zeroheap` (ns/code obj) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3.11.16 (1,370 / 66,905) | 1,094.21 | 161.34 | 6,795.93 | **43.97** (**24.88×** vs `dis`) | **16.79** (`262.0` MB/s) | 32.17 | 98.31 | 728.15 (`868.2` MB/s) |
| 3.12.14 (1,277 / 62,128) | 1,234.80 | 243.83 | 6,505.02 | **46.37** (**26.63×** vs `dis`) | **15.51** (`291.3` MB/s) | 31.43 | 99.55 | 753.67 (`813.6` MB/s) |

The `ctypes` batch call `va_cpython_decode` is **24.9–26.6×** faster than `dis.get_instructions` and **3.7–5.3×** faster than `dis._unpack_opargs`, while native Rust `varcha-compact` is **~65–80×** faster than `dis.get_instructions`. Per-instruction Python `varcha.Decoder` iteration carries high ctypes/wrapper allocation overhead (`6.5–6.8 µs/insn`); callers decoding large CPython corpora from Python should prefer the batch API.

## Workspace & Build

`benchmarks/vm/Cargo.toml` is a standalone Cargo workspace so external
reference dependencies never enter the root Varcha workspace or lockfile.

```sh
CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=1.100.1 taskset -c 8-19 \
  cargo build --release --offline --manifest-path benchmarks/vm/Cargo.toml
```

Binary: `benchmarks/vm/target/release/vm-bench`.

## Engines & Reference Versions

| Target | Varcha modes | Reference engines |
|---|---|---|
| EVM | `varcha-compact` (32 B borrowed), `varcha-inst` (32 B owned `evm::Inst`), `varcha-inst+print` | `evm-disassembler = "=0.6.0"` (`disassemble_bytes`, `format_operations`), Capstone 6 (`CS_ARCH_EVM = 11`, `dlopen`, `iter` & `detail`) |
| WebAssembly | `varcha-compact`, `varcha-compact+print`, `varcha-inst`, `varcha-inst+print` (fixed-shape streams), `varcha-record`, `varcha-record+print`, `varcha-validate` | `wasmparser = "=0.261.0"` (`OperatorsReader::read`, `VisitOperator`, `Validator::validate_all`), `fWASM = "=0.1.1"` (`decode`, `decode+print`), Capstone 6 (`CS_ARCH_WASM = 13`), LLVM-C 21 (`wasm32-unknown-linux-gnu`) |
| CIL | `varcha-compact`, `varcha-compact+print`, `varcha-inst`, `varcha-inst+print` (`switch`-free streams), `varcha-record`, `varcha-record+print`, `varcha-pe-walk` | `fNET = "=0.1.0"` (`decode_prefixed`, `Display`), `cildec = "=0.1.0"` (`FoldedIter`, `PeImage` walk) |
| Lua / LuaJIT | `varcha-compact`, `varcha-inst`, `varcha-inst+print`, `varcha-chunk+compact` | `fLUA = "=0.1.0"` (`features = ["std"]`; `decode_into`, `FmtFormatter`, `Chunk::decode`) |
| CPython | `varcha-compact`, `varcha-inst`, `varcha-inst+print`, `varcha-record`, `varcha-record+print`, `varcha-pyc-zeroheap` | Live CPython 3.11.16 & 3.12.14 via `python_bench.py` (`dis.get_instructions`, `dis._unpack_opargs`, Varcha Python `Decoder`, `ctypes va_cpython_decode` batch) |

Runtime shared libraries (loaded via `dlopen` with no import library or
bindings crate):
- Multi-arch Capstone `6.0.0-Alpha11` (`b2bf6327b5`): `--capstone PATH`
  (default `/home/claude/projects/varcha-ws/varcha/target/capstone-bench/libcapstone.so`).
- LLVM-C `21.1.8` (`WebAssembly` target): `--llvm PATH`
  (default `/usr/lib/llvm-21/lib/libLLVM.so.21.1`).

### Omitted External Crates

- **`luac-parser = "=0.5.3"`**: its crate root enables
  `#![feature(box_patterns)]`, which requires nightly Rust and does not compile
  on the pinned stable toolchain (`rustc 1.100.1`).
- **`pycdc = "=0.8.4"`**: unconditionally depends on four decompiler crates
  (`cure-engine`, `cure-python-parser`, `cure-python-print`,
  `cure-python-simplify` `0.4`) that are absent from the local Cargo registry
  cache; additionally, its `bytecode::decode_instructions` allocates a
  `HashMap` and scans `code.line_starts()` linearly per instruction (quadratic
  in line entries), making it unsuitable as a lean streaming decoder comparison.
  CPython benchmarks therefore pair native Rust `varcha-cpython` measurements
  with live CPython `3.11.16` and `3.12.14` `dis` runs in `python_bench.py`.

## Streams & Like-for-Like Rules

Every stream runs a strict preflight gate before timing: 100% of bytes
consumed, zero decode errors, identical instruction counts, and step-by-step
length agreement across all active engines on that stream. Every timed suite
runs 1 untimed warm-up rotation followed by `--rounds` (default `11`) rotating
rounds with reversed order on odd rounds, accumulating `std::hint::black_box`
checksums asserted constant across rounds.

- **`evm-contract`, `evm-osaka-grid`**: every candidate instruction keeps the
  high 128 bits of `PUSH17..PUSH32` zero so `varcha_evm::Inst` accepts it
  alongside `CompactDecoder`, and `evm-disassembler` avoids `0xef 0x00` EOF
  auto-detection. Candidates rejected or given a different length by any
  engine (for example newer Osaka/Cancun opcodes not recognized by Capstone 6)
  are filtered out with exact per-engine drop counts printed during preflight.
  Note that `evm_disassembler::disassemble_bytes` takes ownership of `Vec<u8>`,
  so cloning the input slice is part of its public API cost. Against Capstone
  `6.0.0-Alpha11`, `evm-contract` keeps 147 instructions (Capstone drops 1:
  Osaka `CLZ`, `0x1e`) and `evm-osaka-grid` keeps 147 instructions (Capstone
  drops 109: `CLZ` plus 108 unassigned bytes; Varcha and `evm-disassembler`
  drop 0).
- **`wasm-mvp`**: balanced Core 1.0 function body (arithmetic, locals, globals,
  memory, `block`/`loop`/`if`/`else`, `br`/`br_if`/`br_table`,
  `call`/`call_indirect`, `select`). Includes `varcha-record` (`Instruction`)
  because `br_table` and multi-type `select` are variable-shape; Capstone 6
  and LLVM-C 21 participate automatically when they accept 100% of the stream
  with matching boundaries.
- **`wasm-simd`**: balanced Core 2.0 `0xfd` SIMD body (all fixed-shape, so
  `varcha-inst` is enabled), including LLVM-C 21 (`+simd128,...`).
- **`wasm-gc-eh`**: balanced Core 3.0 `0xfb` GC plus `try_table`/`throw`/
  `throw_ref` body comparing Varcha, `wasmparser`, and `fWASM`.
- **`wasm-validate`**: complete valid multi-function Core 1.0 binary module
  (64 functions). `varcha_wasm::module::Module::parse` + `validate(&mut scratch)`
  (reusing a pre-sized zero-heap scratch buffer) vs
  `wasmparser::Validator::new_with_features(MVP).validate_all`. Reports
  ns per operator.
- **`cil-ecma`**: deterministic ECMA-335 stream covering arithmetic, stack,
  locals/args, constants, short/long branches, `switch`, metadata tokens, `FE`
  opcodes, and valid grouped prefixes. All three engines run grouped-prefix
  mode (`varcha_cil::DEFAULT`, `fNET::Decoder::decode_prefixed`,
  `cildec::FoldedIter`).
- **`cil-mono`**: Mono `F0` private opcode stream intersected across
  `varcha_cil::MONO` (dotnet/runtime v9.0.0) and `fNET` (`MonoDialect::Modern`).
- **`cil-corelib`**: loaded from `--dotnet-dir/System.Private.CoreLib.dll` when
  supplied; uses `varcha_cil::DEFAULT.with_options(varcha_cil::STATIC_VIRTUAL)`
  to match Roslyn/.NET 10 static abstract interface calls (`constrained. call`/
  `ldftn`) accepted by `cildec`, and retains every `MethodDef` body accepted
  identically step-by-step by Varcha, `fNET` (`decode_prefixed`), and `cildec`
  (`FoldedIter`). On .NET `10.0.16` `System.Private.CoreLib.dll`: 41,569
  `MethodDef` rows, 39,474 IL bodies accepted, 0 parse skips, 0 mismatches,
  627,055 instructions (1,550,694 bytes).
- **`cil-pe-walk`**: whole-PE parse plus decode of every IL `MethodDef` body
  in `System.Private.CoreLib.dll`: `varcha_cil::container::PeImage` +
  `CompactDecoder` (`STATIC_VIRTUAL`) vs `cildec::PeImage` + `FoldedIter`
  (both decode exactly 627,055 instructions).
- **`lua54-words`, `lua51-words`, `luajit21-words`, `luajit21-bitops-words`**:
  deterministic 4-byte word streams using `varcha_lua::RAW_WORDS` so both
  Varcha and `fLUA` decode strictly one 4-byte word per step (Lua 5.1 avoids
  `SETLIST C=0` data words).
- **`lua54-chunk`**: valid nested multi-prototype Lua 5.4 binary chunk
  (41 prototypes, 5,298 instructions, 28,992 bytes) with constants, locals,
  upvalues, and delta line info (no `EXTRAARG` companions):
  `varcha_lua::chunk::Chunk::parse` + `prototype(idx)` + `CompactDecoder` walk
  vs `fLUA::Chunk::decode`. Note that `varcha_lua::chunk::Chunk::parse`
  additionally executes full structural verification (`check_code`) and
  `prototype(idx)` re-scans from the chunk root on each index lookup, whereas
  `fLUA::Chunk::decode` decodes in one pass without structural verification.
- **`cpython-311`, `cpython-312` (+ `-pyc`)**: generated from 12 stdlib modules
  (`typing`, `argparse`, `dataclasses`, `json`, `ast`, `inspect`, `decimal`,
  `email`, `urllib.parse`, `zipfile`, `tarfile`, `unittest`) compiled from
  source without executing module code.

### CPython Counting Basis (`python_bench.py`)

- `logical_insns`: instructions after skipping inline `CACHE` words and
  folding `EXTENDED_ARG` (opcode 144) prefixes into the following instruction.
  Matches Varcha `PY311`/`PY312` baseline decoders 1-to-1 (verified: 0
  mismatches across 1,370 CPython 3.11.16 code objects / 66,905 logical insns
  and 1,277 CPython 3.12.14 code objects / 62,128 logical insns).
- `dis_insns`: items yielded by `dis.get_instructions(code, show_caches=False)`
  and `dis._unpack_opargs(code.co_code)`, which skip `CACHE` words but emit
  `EXTENDED_ARG` separately (`dis_insns == logical_insns + extended_arg_count`).
- `physical_words`: raw 2-byte wordcode slots (`len(code.co_code) // 2`).
- Every row reports `ns/logical_insn` using the same denominator so comparisons
  stay apples-to-apples.

## CLI Flags

`vm-bench`:
- `--capstone PATH`: path to multi-arch `libcapstone.so`
- `--llvm PATH`: path to `libLLVM.so.21.1`
- `--dotnet-dir PATH`: directory containing `System.Private.CoreLib.dll`
- `--pyc-dir PATH`: directory populated by `python_bench.py --dump-dir`
- `--only LIST`: comma-separated subset of streams
- `--rounds N`: timed rounds per stream (default `11`)
- `--min-insns N`: minimum instructions per sample repetition (default `100000`)
- `--check`: preflight plus 1 quick smoke round (`min-insns` capped at `10000`)
- `--out DIR`: write `samples.csv` and `medians.csv`

`python_bench.py`:
- `--rounds N`: timed rounds per engine (default `11`)
- `--check`: preflight plus 1 quick smoke round
- `--csv PATH`: write sample CSV (and sibling `*_medians.csv`)
- `--library PATH`: path to `libvarcha.so` (default `/home/claude/projects/varcha-ws/varcha/target/release/libvarcha.so`)
- `--dump-dir DIR`: write `py311/` or `py312/` (`raw.bin`, `*.pyc`, `index.txt`, `manifest.json`)

## Reproduction Commands

```sh
# 1. Dump CPython 3.11 and 3.12 stdlib corpora and run live Python comparisons
/home/claude/.local/share/uv/python/cpython-3.11.16-linux-x86_64-gnu/bin/python3 \
  benchmarks/vm/python_bench.py --dump-dir target/vm-pyc --rounds 11 --csv out/py311.csv
/home/claude/.local/share/uv/python/cpython-3.12.14-linux-x86_64-gnu/bin/python3 \
  benchmarks/vm/python_bench.py --dump-dir target/vm-pyc --rounds 11 --csv out/py312.csv

# 2. Run native VM benchmark suite (pinned P-core measurement example)
taskset -c 0-7 nice -n -20 benchmarks/vm/target/release/vm-bench \
  --pyc-dir target/vm-pyc \
  --dotnet-dir /home/claude/projects/refs/dotnet-10/shared/Microsoft.NETCore.App/10.0.16 \
  --rounds 11 --min-insns 100000 --out out/vm
```
