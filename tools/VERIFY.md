# Verifying Varcha and measuring the gates

This page lists the scripts that verify a tree and measure speed gates, how to run them, and what a pass looks like. [STATUS.md](../STATUS.md) defines the gates and records current results (`b554689`, `r32-beat-yaxpeax`, 23 December 2026).

## Toolchain and inputs

- **Rust `1.100.1`** builds, verifies, and times every tree (overridable via `VARCHA_TOOLCHAIN`). The workspace MSRV is `1.97`. Windows cross-checks run on `1.100.1`, `1.99.0`, and `1.97.1`.
- **`CARGO_INCREMENTAL=0`** is mandatory for every verified, timed, or packaged build; incremental release builds on path crates change codegen and can slow loops significantly.
- **Bare-metal targets:** `aarch64-unknown-none` and `x86_64-unknown-none` for freestanding links in `tools/verify.py`.
- **Host tools:** Clang (C/C++17 clients and `c_bench`), Python 3 invoked as `python3 -I -B`, and `taskset`.
- **Benchmark data:** restore the `bench-data` branch into `target/` (x86 streams including `inputs-x87`, XED inventory inputs, A64 oracle streams). A saved `target/a64-oracle/base.bin` is optional; the digest itself is checked.
- **Reference checkouts:** sibling `../iced` (`valeria-org/iced` at `eb021de2c`) and `../fARM64` (`binsnake/fARM64`), referenced only by standalone benchmark workspaces.

## Full verification: `tools/fullcheck.sh`

```sh
VARCHA_CPUS=8-19 bash tools/fullcheck.sh LABEL
```

Logs and `summary.txt` are written under `target/fullcheck/LABEL`; exits `0` only on full pass. `VARCHA_CPUS` keeps builds off timing cores.

| Step | What it runs | Pass baseline (`b554689`, ABI `10`, all `10` targets) |
|---|---|---|
| `verify` | `tools/verify.py`: `rustfmt`, `rustdoc -D warnings`, `clippy -D warnings`, all/no-default/isolated-backend tests, feature isolation, freestanding links | **`2,076 + 1,106 + 161 = 3,343` tests passed**, `0` failed; `14` crates; links **`3,754,472` B** (`aarch64-unknown-none`) and **`3,575,808` B** (`x86_64-unknown-none`) |
| `cbuild`, `c-client`, `cpp-client` | `libvarcha`, C11 and C++17 example clients (`-Werror`), plus `python_adaptive.cpp` and `wasm_threads.cpp` | **`890` parity rows** and **`2,560` profile bit positions (`41` CSV cols)**, each client |
| `native-abi` | `tools/check_native_abi.py` against Clang 21 layouts | `ABI 10, 634 functions, 244 records, 1799 fields` |
| `python` | Python binding test suite against `libvarcha.so` | **`625` tests**, `OK` |
| `oracle` | A64 equality oracle across C5 streams and inventory | `5,910,594` cases, SHA-256 `81e58656ba14ead87603d8bfe7210c4a374f3e689f947c4b397b3a8ebbb62497`, `0` diffs |
| `packed` | Every x86 packed record vs full decoder over XED inventory | `ok 13713930 matching-errors 5804182 mismatches 0` |
| `lengths` | `scan_lengths` vs `summary_at` | `lengths 17338476 errors 370920 streams 1325386 mismatches 0` |
| `fuzz-build`, `fuzz-replay` | Saved fuzzer reproducers | `74 reproducers: 0 still fail, 74 pass` |
| `win-*` | `tools/windows-check.sh` | `12` runs, each `rc=0` |

## Windows cross-check: `tools/windows-check.sh`

```sh
bash tools/windows-check.sh LOG_DIR [TOOLCHAIN...]
```

Runs `cargo clippy --workspace --all-targets -D warnings` for `x86_64-pc-windows-msvc` and `x86_64-pc-windows-gnu`, with all features and without default features, across Rust `1.100.1`, `1.99.0`, and `1.97.1` (`12` runs total, covering all `14` packages including `varcha-c`).

## LLVM MC trees for A1: `tools/fetch-llvm-mc.sh`

```sh
bash tools/fetch-llvm-mc.sh ../llvm-mc-a8d64261
```

Makes a shallow sparse fetch of `llvm/test/MC/X86` (`666` files) and `llvm/test/MC/Disassembler/X86` (`190` files) at `a8d64261bc4d45209be621bd01a4349aa99e50dd` for `tools/check_xed_inventory.py`, the AVX census, and `tools/check_xed_more.py`.

## Arm32 and CIL live reference checks

Set `VARCHA_LIBRARY=$PWD/target/release/libvarcha.so`, `PYTHONPATH=bindings/python`, `PATH="/home/claude/projects/refs/llvm-21.1.0-bin/bin:/home/claude/projects/refs/dotnet-10:$PATH"`, `DOTNET_CLI_TELEMETRY_OPTOUT=1`, and `DOTNET_NOLOGO=1` (run with `python3 -B` so `PYTHONPATH` resolves):

```sh
python3 -B tools/check_aarchmrs.py /home/claude/projects/refs/aarchmrs-2026-03/Instructions.json --all-words --typed --llvm23-bin /home/claude/projects/refs/llvm-23.1.5-bin/bin
python3 -B tools/check_a32_aliases.py /home/claude/projects/refs/aarchmrs-2026-03/Instructions.json
python3 -B tools/check_thumb16.py --llvm-mc /home/claude/projects/refs/llvm-21.1.0-bin/bin/llvm-mc --llvm-lib /usr/lib/llvm-21/lib/libLLVM.so.21.1
python3 -B tools/check_mainline.py
python3 -B tools/check_mve.py /home/claude/projects/refs/llvm-mc-arm-21.1.0
python3 -B tools/check_cil.py /home/claude/projects/refs/cil/mono-6.12.0.182-opcode.def /home/claude/projects/refs/cil/v9.0.0-opcode.def
python3 -B tools/check_mono.py /home/claude/projects/refs/cil
python3 -B tools/check_mono_jit.py /home/claude/projects/refs/cil
python3 -B tools/check_cil_operators.py /home/claude/projects/refs/cil/mono-6.12.0.182-opcode.def /home/claude/projects/refs/cil/v9.0.0-opcode.def /home/claude/projects/refs/cil
```

## Line endings: `tools/eolcheck.sh`

```sh
bash tools/eolcheck.sh BRANCH [BASE]
```

The repository mixes CRLF files (`README.md`, `bindings/README.md`, `bindings/python/README.md`) and LF files (`STATUS.md`, `API.md`, `PERFORMANCE.md`, etc.). Prints `eol changes: 0` and exits `0` only when no file switched line-ending style.

## Speed gates: `benchmarks/gates`

Run timed binaries on one quiet performance core (`taskset -c 3`, `nice -20` when available); build on E-cores (`8-19`).

```sh
VARCHA_CPUS=8-19 bash benchmarks/gates/build.sh . target/gates/bin
bash benchmarks/gates/measure.sh target/gates/bin target/gates/out standing gate c4 c5 c6
python3 -I -B benchmarks/gates/readings.py inst target/gates/out
python3 -I -B benchmarks/gates/readings.py c4 target/gates/out
python3 -I -B benchmarks/gates/readings.py c5 target/gates/out
python3 -I -B benchmarks/gates/readings.py c6 target/gates/out
```

| Gate | Reading | Limit |
|---|---|---|
| C1 | `inst-next` over faster of `iced` and `yaxpeax` across all `18` streams | Every run `<= 1.00`, every median `< 1.00` |
| C2 | `inst-next` over `iced` | `<= 1.25` |
| C3 | `lengths` (`scan_lengths`) over `iced` | `<= 0.80` |
| C4 | `format-{intel,masm,nasm,gas}-inst`, `format-fast-bytes`, `encode-inst`, `info-inst`, `relocate-bytes` over `iced` (and Zydis 5.0.0 via `benchmarks/zydis/run.py --c4`) | `<= 1.00` |
| C5 | `compact`/`record` over `fARM64`; `record+print` over `farm+print`, LLVM-C 21, and Capstone 6 | `<= 1.00` |
| C6 | C batch (`c_bench`) over Rust `inst`; C decode+details over Zydis 5.0.0 | `<= 1.15`; `<= 1.00` |
| C7 | `benchmarks/footprint` and `tools/footprint.py` | `x86::Inst <= 48` B, `arm::Inst <= 40` B; stack/code reported |

Zydis 5.0.0 (`b4ebc9a`) and C7 footprint commands:

```sh
python3 -I -B benchmarks/zydis/run.py --zydis-tree Z --zycore-tree Z/dependencies/zycore --amd64 target/inputs --amd64 target/inputs-vector --legacy-tests ../iced/src/UnitTests/Intel/Decoder --out target/zydis-c6 --rounds 16
python3 -I -B benchmarks/zydis/run.py --zydis-tree Z --zycore-tree Z/dependencies/zycore --c4 --amd64 target/inputs --out target/zydis-c4 --rounds 16
CARGO_INCREMENTAL=0 cargo run --release --offline --manifest-path benchmarks/footprint/Cargo.toml --features stack --bin varcha-footprint -- target/inputs
CARGO_INCREMENTAL=0 python3 tools/footprint.py
```

### Judging a decoder change

Compare against the parent tree in alternating pairs so host speed drift cancels:

```sh
bash benchmarks/gates/build.sh PARENT_TREE target/gates/a
bash benchmarks/gates/build.sh . target/gates/b
bash benchmarks/gates/pairs.sh target/gates/a target/gates/b target/gates/gate 10 11 iced,yaxpeax,inst-next
bash benchmarks/gates/pairs.sh target/gates/a target/gates/b target/gates/standing 3 5
python3 -I -B benchmarks/gates/readings.py inst target/gates/gate
python3 -I -B benchmarks/gates/readings.py inst target/gates/standing
```

Acceptance bar: every C1 run `<= 1.00` and median `< 1.00`; C2/C3 hold; no stream `>= 1.5%` slower on `inst-next` per pair; oracle digest, packed checks, length checks, and coverage unchanged; no unrecorded ABI change; and no generated or imported tables. For sub-4% differences, settle with `perf stat` instruction/cycle counts on P-core 7.
