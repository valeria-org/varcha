# Bytecode and VM Benchmarks (`benchmarks/vm`)

Standalone benchmark suite comparing Varcha's five VM/bytecode backends
(`varcha-evm`, `varcha-wasm`, `varcha-cil`, `varcha-lua`, `varcha-cpython`)
against external reference engines and live CPython interpreters.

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
| WebAssembly | `varcha-compact`, `varcha-inst` (fixed-shape streams), `varcha-record`, `varcha-record+print`, `varcha-validate` | `wasmparser = "=0.261.0"` (`OperatorsReader::read`, `VisitOperator`, `Validator::validate_all`), `fWASM = "=0.1.1"` (`decode`, `decode+print`), Capstone 6 (`CS_ARCH_WASM = 13`), LLVM-C 21 (`wasm32-unknown-linux-gnu`) |
| CIL | `varcha-compact`, `varcha-record`, `varcha-record+print`, `varcha-pe-walk` | `fNET = "=0.1.0"` (`decode_prefixed`, `Display`), `cildec = "=0.1.0"` (`FoldedIter`, `PeImage` walk) |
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

## Pinned P-Core Results

Pending pinned P-core (`nice -n -20`) measurements after merge. Do not record
E-core `--check` smoke timings here.
