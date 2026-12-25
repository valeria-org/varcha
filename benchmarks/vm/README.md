# Bytecode and VM Benchmarks (`benchmarks/vm`)

Standalone benchmark suite comparing Varcha's five VM/bytecode backends
(`varcha-evm`, `varcha-wasm`, `varcha-cil`, `varcha-lua`, `varcha-cpython`)
against external reference engines and live CPython interpreters.

## Pinned P-Core Results (rustbox, 25 December 2026)

Measured on `rustbox` (Intel Core Ultra 7 265, Linux 7.0, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `CARGO_INCREMENTAL=0`), pinned to P-core 3 at `nice -20`, `11` rotating rounds, at `r37-owned-record-speed-and-cpp-parity` (`a1dfb61`, raw log `target/r37-logs/vm-v4-r37.txt`). Live CPython interpreter runs (`python-311*`, `python-312*`) remain from the quiet 23 December 2026 measurement (`load 1.20–1.22`). Raw data: [samples.csv](samples.csv), [medians.csv](medians.csv), [python-311.csv](python-311.csv), [python-311_medians.csv](python-311_medians.csv), [python-312.csv](python-312.csv), [python-312_medians.csv](python-312_medians.csv).

### EVM (median ns/insn)

| Stream | `varcha-compact` | `varcha-inst` | `varcha-inst+print` | `evm-disassembler` | `evm-disassembler+fmt` | Capstone 6 `iter` | Capstone 6 `detail` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `evm-contract` (147 insns) | **3.15** | **7.03** | **97.70** | 20.00 | 197.06 | 132.92 | 133.92 |
| `evm-osaka-grid` (147 insns) | **2.51** | **4.58** | **69.12** | 12.01 | 143.32 | 96.29 | 96.92 |

`varcha-compact` reaches `1,552.8–1,743.6` MB/s (**0.158–0.209×** `evm-disassembler`, **0.024–0.026×** Capstone 6 `iter`); `varcha-inst` is **0.352–0.381×** `evm-disassembler`; `varcha-inst+print` is **0.482–0.496×** `evm-disassembler+fmt` and **0.718–0.735×** Capstone 6 `iter`.

### WebAssembly (median ns/insn)

| Stream | `varcha-compact` | `varcha-compact+print` | `varcha-record` | `varcha-record+print` | `wasmparser-read` | `wasmparser-visit` | `fWASM-decode` | `fWASM-decode+print` | LLVM 21 `disasm` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `wasm-mvp` (945 insns) | **7.16** | **24.71** | 45.41 | 63.02 | 10.11 | 1.72 | 14.52 | 34.25 | 57.95 |
| `wasm-simd` (769 insns, `varcha-inst`: **14.83**, `inst+print`: **29.40**) | **8.02** | **27.37** | 47.14 | 97.55 | 11.35 | 3.60 | 20.13 | 47.28 | 73.64 |
| `wasm-gc-eh` (769 insns) | **9.62** | **35.28** | 72.73 | 121.84 | 22.35 | 7.05 | 30.80 | 66.65 | — |

Module validation (`wasm-validate`, 64 funcs / 13,757 ops / 26,871 B): `varcha-validate` (zero-heap 64 KiB scratch, exact `Diagnostic` offsets) **7.26** ns/op (`256.6` MB/s) beats `wasmparser-validate` **7.57** ns/op (`246.0` MB/s, **0.959×**, down from `1.56×` in `r31` and `8.62×` earlier) via cached top control frames, `const` memory/numeric tables, `divq`-free 1-byte MVP stack ops, and split `Read::leb`/`leb_slow`. `varcha-compact` beats both `wasmparser-read` (**0.430–0.708×**) and `fWASM-decode` (**0.312–0.493×**) across all three streams (`275.1–554.6` MB/s); `varcha-compact+print` beats `fWASM-decode+print` (**0.529–0.721×**) and LLVM 21 (**0.372–0.426×**); on `wasm-simd`, `varcha-inst` beats `fWASM-decode` (**0.737×**, `1.307×` `wasmparser-read`) and `varcha-inst+print` beats `fWASM-decode+print` (**0.622×**) and LLVM 21 (**0.399×**).

*(Prior `r35` run, 25 December 2026, load `18.40 → 18.36`, raw log `target/r35-logs/vm-r35.txt`: `wasm-validate` `6.37` vs `6.71` ns/op = `0.95×`, `wasm-mvp` `7.85`/`28.44`, `wasm-simd` `8.39`/`31.88`, `wasm-gc-eh` `7.84`/`30.90` ns/insn.)*

### CIL (median ns/insn; `.NET 10.0.12 System.Private.CoreLib.dll`)

| Stream | `varcha-compact` | `varcha-compact+print` | `varcha-record` | `varcha-record+print` | `fNET-decode` | `fNET-decode+print` | `cildec-folded` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `cil-ecma` (87 insns) | **7.39** | **35.86** | 36.65 | 73.94 | 20.16 | 44.46 | 18.88 |
| `cil-mono` (34 insns, `varcha-inst`: **8.32**, `inst+print`: **22.30**) | **6.36** | **24.59** | 33.69 | 64.47 | 17.69 | 36.42 | — |
| `cil-corelib` (627,015 insns) | **8.16** | **23.34** | 34.97 | 63.90 | 19.44 | 40.19 | 16.25 |

Full PE parse + all `39,469` accepted method bodies (`cil-pe-walk`, `15,576,872` B, `627,015` insns, `0` skips/mismatches): `varcha-pe-walk` **12.14** ns/insn (`1,951.4` MB/s) beats `cildec-pe-walk` **17.93** ns/insn (`1,321.4` MB/s, **0.677×**). `varcha-compact` beats `fNET-decode` (**0.360–0.420×**, incl. `cil-mono` via `const` `MONO_FAST`/`OP_TABLE` and `1` B `cil::CompactDecoder`) and `cildec-folded` (**0.391–0.502×**); `varcha-compact+print` beats `fNET-decode+print` (**0.581–0.807×**). On `cil-mono`, outlining `#[cold] pack_prefixes`/`format_inst_prefixed` and using `StackBuf::<64>` with `#[inline(always)] decode_inst` cut `varcha-inst` to **8.32** ns (**0.470×** `fNET-decode`, paired **0.549×** vs `r36`) and `varcha-inst+print` to **22.30** ns (**0.612×** `fNET-decode+print`, paired **0.617×** vs `r36`).

*(Prior `r35` run, load `18.40 → 18.36`: `cil-ecma` `6.93`/`35.48`, `cil-mono` `6.62`/`28.13` and `inst` `16.07`/`inst+print` `36.41`, `cil-corelib` `8.23`/`28.85` ns/insn.)*

### Lua and LuaJIT (median ns/insn)

| Stream | `varcha-compact` | `varcha-compact+print` | `varcha-inst` | `varcha-inst+print` | `fLUA-decode` | `fLUA-decode+print` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `lua54-words` (83 insns) | **2.38** | **63.20** | **5.12** | **52.35** | 13.62 | 190.84 |
| `lua51-words` (38 insns) | **2.46** | **62.49** | **5.42** | **52.27** | 14.87 | 94.89 |
| `luajit21-words` (97 insns) | **2.21** | **62.61** | **5.43** | **52.32** | 14.40 | 149.04 |
| `luajit21-bitops-words` (97 insns) | **2.26** | **63.37** | **5.38** | **52.97** | 14.49 | 149.24 |

`varcha-compact` reaches `1,552.3–1,727.1` MB/s (**0.153–0.175×** `fLUA-decode`, paired `0.957–1.011×` vs `r36`). With `#[inline(always)] pack_decoded`/`decode_inst` and a self-contained head decode, owned `varcha-inst` dropped to **`5.12–5.43` ns (`701.9–744.6` MB/s, `0.364–0.377×` `fLUA-decode`, paired `0.356–0.390×` vs `r36`)** — closing `lua54-words` and cutting all four Lua/LuaJIT dialects by more than `2.5×`. Both `varcha-compact+print` (**0.331–0.659×**) and `varcha-inst+print` (**0.274–0.551×**, paired `0.853–0.874×` vs `r36`) beat `fLUA-decode+print` across **all 4 dialects**. On `lua54-chunk` (41 prototypes, 5,298 insns, 28,992 B), `varcha-chunk+compact` **12.43** ns/insn (`420.0` MB/s) beats `fLUA-chunk` **21.52** ns/insn (`242.5` MB/s, **0.578×**, down from `0.75×` in `r35` and `2.95×` in `r31`) while keeping **100% full structural `check_code` verification** via single-pass `Chunk::parse_and_visit`, word-level `check_code_lua54`, and the 257-byte `Tags54` cache.

### CPython 3.11.16 & 3.12.14 (12 stdlib modules, median ns/logical insn)

| Version (code objs / logical insns) | `dis.get_instructions` (23 Dec) | `dis._unpack_opargs` (23 Dec) | `varcha.Decoder` (Python, 23 Dec) | `ctypes va_cpython_decode` (23 Dec) | Rust `varcha-compact` (`r37`) | Rust `varcha-inst` (`r37`) | Rust `varcha-inst+print` (`r37`) | Rust `varcha-pyc-zeroheap` (ns/code obj, `r37`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3.11.16 (1,370 / 66,905) | 1,094.21 | 161.34 | 6,795.93 | **43.97** (**24.88×** vs `dis`) | **17.04** (`258.2` MB/s) | 32.88 | 99.09 | 821.31 (`769.7` MB/s) |
| 3.12.14 (1,277 / 62,128) | 1,234.80 | 243.83 | 6,505.02 | **46.37** (**26.63×** vs `dis`) | **17.36** (`260.3` MB/s) | 35.73 | 110.46 | 783.43 (`782.7` MB/s) |

The `ctypes` batch call `va_cpython_decode` is **24.9–26.6×** faster than `dis.get_instructions` and **3.7–5.3×** faster than `dis._unpack_opargs`, while native Rust `varcha-compact` measures **`17.04–17.36` ns/insn (`258.2–260.3` MB/s, `64–71×` faster than `dis.get_instructions`)**. Per-instruction Python `varcha.Decoder` iteration carries high ctypes/wrapper allocation overhead (`6.5–6.8 µs/insn`); callers decoding large CPython corpora from Python should prefer the batch API.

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
