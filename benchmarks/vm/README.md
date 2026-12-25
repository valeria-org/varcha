# Bytecode and VM Benchmarks (`benchmarks/vm`)

Standalone benchmark suite comparing Varcha's five VM/bytecode backends
(`varcha-evm`, `varcha-wasm`, `varcha-cil`, `varcha-lua`, `varcha-cpython`)
against external reference engines and live CPython interpreters.

## Pinned P-Core Results (rustbox, 25 December 2026)

Measured on `rustbox` (Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `CARGO_INCREMENTAL=0`), pinned to P-core 3 at `nice -20` (`2.38` GHz; host load `18.40 19.78 21.63` before → `18.36 19.75 21.61` after), `11` rotating rounds, at `r35-validate-chunk-and-decoder-parity` (`f20a9aa`, raw log `target/r35-logs/vm-r35.txt`). Live CPython interpreter runs (`python-311*`, `python-312*`) remain from the quiet 23 December 2026 measurement (`load 1.20–1.22`). Raw data: [samples.csv](samples.csv), [medians.csv](medians.csv), [python-311.csv](python-311.csv), [python-311_medians.csv](python-311_medians.csv), [python-312.csv](python-312.csv), [python-312_medians.csv](python-312_medians.csv).

### EVM (median ns/insn)

| Stream | `varcha-compact` | `varcha-inst` | `varcha-inst+print` | `evm-disassembler` | `evm-disassembler+fmt` | Capstone 6 `iter` | Capstone 6 `detail` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `evm-contract` (147 insns) | **2.94** | **6.34** | **91.18** | 17.57 | 181.83 | 122.67 | 123.65 |
| `evm-osaka-grid` (147 insns) | **2.86** | **5.23** | **78.04** | 13.05 | 159.66 | 108.91 | 109.43 |

`varcha-compact` reaches `1,529.6–1,664.3` MB/s (**0.17–0.22×** `evm-disassembler`); `varcha-inst+print` is **0.49–0.50×** `evm-disassembler+fmt` and **0.72–0.74×** Capstone 6 `iter`.

### WebAssembly (median ns/insn)

| Stream | `varcha-compact` | `varcha-compact+print` | `varcha-record` | `varcha-record+print` | `wasmparser-read` | `wasmparser-visit` | `fWASM-decode` | `fWASM-decode+print` | LLVM 21 `disasm` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `wasm-mvp` (945 insns) | **7.85** | **28.44** | 56.30 | 76.31 | 11.82 | 2.35 | 20.68 | 43.59 | 67.84 |
| `wasm-simd` (769 insns, `varcha-inst`: **16.13**, `inst+print`: **32.58**) | **8.39** | **31.88** | 57.80 | 118.48 | 12.95 | 4.31 | 28.78 | 58.30 | 85.28 |
| `wasm-gc-eh` (769 insns) | **7.84** | **30.90** | 68.11 | 111.54 | 19.90 | 6.32 | 30.56 | 61.50 | — |

Module validation (`wasm-validate`, 64 funcs / 13,757 ops / 26,871 B): `varcha-validate` (zero-heap 64 KiB scratch, exact `Diagnostic` offsets) **6.37** ns/op (`292.4` MB/s) beats `wasmparser-validate` **6.71** ns/op (`277.6` MB/s, **0.95×**, down from `1.56×` in `r31` and `8.62×` earlier) via cached top control frames, `const` memory/numeric tables, `divq`-free 1-byte MVP stack ops, and split `Read::leb`/`leb_slow`. `varcha-compact` beats both `wasmparser-read` (**0.39–0.66×**) and `fWASM-decode` (**0.26–0.38×**) across all three streams (`251.1–529.8` MB/s); `varcha-compact+print` beats `fWASM-decode+print` (**0.50–0.65×**) and LLVM 21 (**0.37–0.42×**).

*(Prior busy-host `r34` run, 24 December 2026, load `174.13 → 178.20`, raw log `target/r34-logs/vm-r34.txt`: `wasm-mvp` `compact` `9.46` / `compact+print` `33.15`, `wasm-simd` `8.98` / `34.02`, `wasm-gc-eh` `10.22` / `36.74` ns/insn.)*

### CIL (median ns/insn; `.NET 10.0.12 System.Private.CoreLib.dll`)

| Stream | `varcha-compact` | `varcha-compact+print` | `varcha-record` | `varcha-record+print` | `fNET-decode` | `fNET-decode+print` | `cildec-folded` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `cil-ecma` (87 insns) | **6.93** | **35.48** | 32.13 | 66.57 | 18.84 | 40.02 | 16.63 |
| `cil-mono` (34 insns, `varcha-inst`: **16.07**, `inst+print`: **36.41**) | **6.62** | **28.13** | 34.26 | 66.46 | 19.18 | 39.28 | — |
| `cil-corelib` (627,015 insns) | **8.23** | **28.85** | 33.28 | 61.08 | 19.28 | 39.10 | 16.72 |

Full PE parse + all `39,469` accepted method bodies (`cil-pe-walk`, `15,576,872` B, `627,015` insns, `0` skips/mismatches): `varcha-pe-walk` **10.71** ns/insn (`2,211.8` MB/s) beats `cildec-pe-walk` **15.92** ns/insn (`1,488.6` MB/s, **0.67×**). `varcha-compact` beats `fNET-decode` (**0.35–0.43×**, incl. `cil-mono` via `const` `MONO_FAST`/`OP_TABLE` and `1` B `cil::CompactDecoder`) and `cildec-folded` (**0.42–0.49×**); `varcha-compact+print` beats `fNET-decode+print` (**0.72–0.89×**), and `cil-mono` `varcha-inst`/`inst+print` beat `fNET` (**0.84×** / **0.93×**).

*(Prior busy-host `r34` run, 24 December 2026, load `174.13 → 178.20`: `cil-ecma` `7.66` / `36.50`, `cil-mono` `7.30` / `26.97`, `cil-corelib` `9.42` / `29.06` ns/insn.)*

### Lua and LuaJIT (median ns/insn)

| Stream | `varcha-compact` | `varcha-compact+print` | `varcha-inst` | `varcha-inst+print` | `fLUA-decode` | `fLUA-decode+print` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `lua54-words` (83 insns) | **2.12** | **57.98** | 12.95 | **55.44** | 12.17 | 168.09 |
| `lua51-words` (38 insns) | **2.40** | **63.89** | 13.64 | **56.42** | 14.57 | 93.56 |
| `luajit21-words` (97 insns) | **2.21** | **63.62** | 14.25 | **58.61** | 14.38 | 146.67 |
| `luajit21-bitops-words` (97 insns) | **2.04** | **58.62** | 12.98 | **55.01** | 13.18 | 134.19 |

`varcha-compact` reaches `1,589.7–1,871.1` MB/s (**0.15–0.17×** `fLUA-decode`); both `varcha-compact+print` (**0.34–0.68×**) and `varcha-inst+print` (**0.33–0.60×**) beat `fLUA-decode+print` across **all 4 dialects**. On `lua54-chunk` (41 prototypes, 5,298 insns, 28,992 B), `varcha-chunk+compact` **14.63** ns/insn (`356.8` MB/s) now beats `fLUA-chunk` **19.52** ns/insn (`267.3` MB/s, **0.75×**, down from `2.95×` in `r31` and `4.40×` earlier) while keeping **100% full structural `check_code` verification** via single-pass `Chunk::parse_and_visit`, word-level `check_code_lua54`, and the 257-byte `Tags54` cache.

### CPython 3.11.16 & 3.12.14 (12 stdlib modules, median ns/logical insn)

| Version (code objs / logical insns) | `dis.get_instructions` (23 Dec) | `dis._unpack_opargs` (23 Dec) | `varcha.Decoder` (Python, 23 Dec) | `ctypes va_cpython_decode` (23 Dec) | Rust `varcha-compact` (25 Dec) | Rust `varcha-inst` (25 Dec) | Rust `varcha-inst+print` (25 Dec) | Rust `varcha-pyc-zeroheap` (ns/code obj, 25 Dec) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3.11.16 (1,370 / 66,905) | 1,094.21 | 161.34 | 6,795.93 | **43.97** (**24.88×** vs `dis`) | **21.83** (`201.5` MB/s) | 41.89 | 128.62 | 845.47 (`747.8` MB/s) |
| 3.12.14 (1,277 / 62,128) | 1,234.80 | 243.83 | 6,505.02 | **46.37** (**26.63×** vs `dis`) | **20.29** (`222.7` MB/s) | 40.99 | 130.42 | 997.52 (`614.7` MB/s) |

The `ctypes` batch call `va_cpython_decode` is **24.9–26.6×** faster than `dis.get_instructions` and **3.7–5.3×** faster than `dis._unpack_opargs`, while native Rust `varcha-compact` measured `15.51–16.79` ns/insn (`262.0–291.3` MB/s) at quiet load `1.33` and `20.29–21.83` ns/insn (`201.5–222.7` MB/s) at load `18.40` (**~50–61×** faster than `dis.get_instructions` even under moderate load). Per-instruction Python `varcha.Decoder` iteration carries high ctypes/wrapper allocation overhead (`6.5–6.8 µs/insn`); callers decoding large CPython corpora from Python should prefer the batch API.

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
  `varcha_lua::chunk::Chunk::parse_and_visit` + `CompactDecoder` walk vs
  `fLUA::Chunk::decode`. Note that `Chunk::parse_and_visit` additionally
  executes full structural verification (`check_code`) on every prototype in
  one pass, whereas `fLUA::Chunk::decode` decodes without structural
  verification.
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
