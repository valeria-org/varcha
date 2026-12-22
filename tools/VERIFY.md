# Verifying Varcha and measuring the gates

This page gives the scripts that check a tree and measure the speed gates, how to run each one, and what a pass looks like. [STATUS.md](../STATUS.md) defines the gates and records their evidence. The figures below are those of `main` at `22727b6`, on December 15, 2026.

## Toolchain and inputs

* **Rust 1.100.1** builds, verifies and times every tree. The scripts set `RUSTUP_TOOLCHAIN` from `VARCHA_TOOLCHAIN`, which defaults to 1.100.1, so a tree outside a rustup directory override cannot silently build with the default toolchain. Check a timed binary with `readelf -p .comment`. The workspace's minimum is Rust 1.97 (`rust-version`). The Windows cross-check runs with 1.100.1, 1.99.0 and 1.97.1, whose installations include both Windows standard libraries.
* **`CARGO_INCREMENTAL=0`** applies to every verified, timed or packaged build. A user-level Cargo configuration can make release builds incremental, and an incremental build generates different code. Every script here sets it.
* **Targets:** `aarch64-unknown-none` and `x86_64-unknown-none` for the freestanding links of `tools/verify.py`.
* **Other tools:** clang for the C and C++ clients and `c_bench`, Python 3 run as `python3 -I -B`, and `taskset`.
* **Data:** restore the `bench-data` branch into `target/` as its README describes: the x86 streams, including `inputs-x87`, the XED inventory inputs and the A64 oracle streams. A recorded A64 oracle baseline (`target/a64-oracle/base.bin`) is optional, because the verification checks the oracle's digest itself.
* **Reference checkouts** sit beside the Varcha checkout: `../iced` (`valeria-org/iced` at `eb021de2c`) and `../fARM64` (`binsnake/fARM64`). The benchmark workspaces name them as path dependencies.

## Full verification: `tools/fullcheck.sh`

```sh
VARCHA_CPUS=8-19 bash tools/fullcheck.sh LABEL
```

It writes one log per step and a `summary.txt` to `target/fullcheck/LABEL`, and exits 0 only on a pass. It takes about 10 minutes on twelve cores. The variables `VARCHA_ROOT`, `VARCHA_DATA`, `VARCHA_LOGS`, `VARCHA_CPUS`, `VARCHA_WINDOWS_TOOLCHAINS`, `VARCHA_TOOLCHAIN` and `VARCHA_ORACLE_SHA` are described at the top of the script. `VARCHA_CPUS` keeps the builds off the cores used for timing.

| Step | What it runs | A pass (ABI 10, all 10 targets) |
|---|---|---|
| `verify` | `tools/verify.py`: formatting, rustdoc and clippy with warnings denied, all-feature, no-default and isolated-backend tests, feature isolation, freestanding links | 2,041 + 1,083 + 161 = 3,285 tests passed, 0 failed; links of 3,242,816 bytes (`aarch64-unknown-none`) and 3,022,768 bytes (`x86_64-unknown-none`) |
| `cbuild`, `c-client`, `cpp-client` | `libvarcha` and the C11 and C++17 example clients with warnings as errors | 890 parity rows and 2,560 profile bit positions, each client |
| `native-abi` | `tools/check_native_abi.py` against clang's layouts | `ABI 10, 634 functions, 244 records, 1799 fields` |
| `python` | the Python binding's tests against `libvarcha.so` | 604 tests, `OK` |
| `oracle` | the A64 equality oracle over the C5 streams and the inventory | 5,910,594 cases, SHA-256 `81e58656ba14ead87603d8bfe7210c4a374f3e689f947c4b397b3a8ebbb62497`, and 0 differences against a recorded baseline (trees before the E1 rename give `3630bebc…`) |
| `packed` | every x86 packed record against the full decoder, over the XED inventory inputs | `ok 13713930 matching-errors 5804182 mismatches 0` |
| `lengths` | the length scan against the full decoder | `lengths 17338476 errors 370920 streams 1325386 mismatches 0` |
| `fuzz-build`, `fuzz-replay` | the fuzzer's saved reproducers | `74 reproducers: 0 still fail, 74 pass` |
| `win-*` | `tools/windows-check.sh` | 12 runs, each `rc=0` |

Test counts grow as tests are added. Mismatches, differences and failures must be 0. The oracle digest and the packed and length counts change only with a reviewed change to decoded results, and the script checks the digest and the zeros itself.

## Windows cross-check: `tools/windows-check.sh`

```sh
bash tools/windows-check.sh LOG_DIR [TOOLCHAIN...]
```

The script runs clippy with warnings denied for `x86_64-pc-windows-msvc` and `x86_64-pc-windows-gnu`, over the whole workspace including the C binding and all targets, once with all features and once without default features. It runs per toolchain: 1.100.1, 1.99.0 and 1.97.1 by default, giving 12 runs. Each toolchain needs both Windows standard libraries. `tools/fullcheck.sh` runs this check.

## LLVM MC trees for A1: `tools/fetch-llvm-mc.sh`

```sh
bash tools/fetch-llvm-mc.sh ../llvm-mc-a8d64261
```

The script makes a shallow, sparse fetch of `llvm/test/MC/X86` (666 files) and `llvm/test/MC/Disassembler/X86` (190 files) at llvm-project `a8d64261bc4d45209be621bd01a4349aa99e50dd`, and nothing else. Pass `--llvm` and `--llvm-dis` with those two paths to `tools/check_xed_inventory.py` ([XED inventory](../backends/x86/XED-INVENTORY.md)), the AVX census and `tools/check_xed_more.py`.

## Arm32 and CIL live reference checks

With `VARCHA_LIBRARY=$PWD/target/release/libvarcha.so PYTHONPATH=bindings/python PATH="/home/claude/projects/refs/llvm-21.1.0-bin/bin:/home/claude/projects/refs/dotnet-10:$PATH" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1` (use `python3 -B`, not `-I`, so `PYTHONPATH` resolves):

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

The repository mixes CRLF files (`README.md`) and LF files (`STATUS.md`). This script lists every file that a branch moved from one style to the other, and exits 1 if there is one. Run it before merging.

## Speed gates: `benchmarks/gates`

Times come from one quiet performance core. Builds and other work run on other cores. The runner waits for the one-minute load to fall below `MAXLOAD` (default 4). On rustbox, an Intel Core Ultra 7 265, timing uses performance core 3 (also 6 and 7 for parallel counting) and builds use the efficiency cores 8–19.

```sh
VARCHA_CPUS=8-19 bash benchmarks/gates/build.sh . target/gates/bin        # every timed binary, rustc checked
bash benchmarks/gates/measure.sh target/gates/bin target/gates/out standing gate c4 c5 c6
python3 -I -B benchmarks/gates/readings.py inst target/gates/out        # C1, C2, C3
python3 -I -B benchmarks/gates/readings.py c4 target/gates/out          # C4 against iced
python3 -I -B benchmarks/gates/readings.py c5 target/gates/out          # C5
python3 -I -B benchmarks/gates/readings.py c6 target/gates/out          # C6 C batch against Rust
```

`measure.sh` takes `VARCHA_INPUTS` (the restored `target`), `VARCHA_CORE` (default 3), `VARCHA_RUNS`, `MAXLOAD` and `VARCHA_CAPSTONE`, a path to `libcapstone.so` 6.0.0-Alpha11 for the C5 Capstone jobs. `run.sh` records each run's load, core frequency and command, and uses `nice -20` when passwordless sudo is available. sudo resets the environment, so the scripts pass variables through `env`.

| Gate | Reading | Limit |
|---|---|---|
| C1 | `inst-next` over the faster of iced and yaxpeax, on all 18 streams | every run ≤ 1.00, every median < 1.00 |
| C2 | `inst-next` over iced | ≤ 1.25 |
| C3 | `lengths` over iced | ≤ 0.80 |
| C4 | the gate rows (`format-{intel,masm,nasm,gas}-inst`, `format-fast-bytes`, `encode-inst`, `info-inst`, `relocate-bytes`) over iced in the same run; Zydis rows by `benchmarks/zydis/run.py --c4` | ≤ 1.00 |
| C5 | `compact` and `record` over fARM64's decoding, and `record+print` over `farm+print`, LLVM-C 21 and Capstone | ≤ 1.00 |
| C6 | the C batch (`c_bench`, `c-decode`) over the Rust packed loop (`inst`); C decoding with details against Zydis by `benchmarks/zydis/run.py` | ≤ 1.15; ≤ 1.00 |
| C7 | `benchmarks/footprint` and `tools/footprint.py`: record sizes, stack and code size | `x86::Inst` ≤ 48 bytes, `arm::Inst` ≤ 40 |

Zydis, from a source checkout of Zydis 5.0.0 (`b4ebc9a`) with its Zycore:

```sh
python3 -I -B benchmarks/zydis/run.py --zydis-tree Z --zycore-tree Z/dependencies/zycore --amd64 target/inputs --amd64 target/inputs-vector --legacy-tests ../iced/src/UnitTests/Intel/Decoder --out target/zydis-c6 --rounds 16
python3 -I -B benchmarks/zydis/run.py --zydis-tree Z --zycore-tree Z/dependencies/zycore --c4 --amd64 target/inputs --out target/zydis-c4 --rounds 16
```

C7:

```sh
CARGO_INCREMENTAL=0 cargo run --release --offline --manifest-path benchmarks/footprint/Cargo.toml --features stack --bin varcha-footprint -- target/inputs
CARGO_INCREMENTAL=0 python3 tools/footprint.py
```

### Judging a change to the decoder

To judge a change, compare it with its parent tree in alternating pairs. Each run is divided by its own iced, and the two trees' times are compared within each pair, so a drift in the host's speed cancels.

```sh
bash benchmarks/gates/build.sh PARENT_TREE target/gates/a
bash benchmarks/gates/build.sh . target/gates/b
bash benchmarks/gates/pairs.sh target/gates/a target/gates/b target/gates/gate 10 11 iced,yaxpeax,inst-next   # gate pairs
bash benchmarks/gates/pairs.sh target/gates/a target/gates/b target/gates/standing 3 5                         # standing, every job
python3 -I -B benchmarks/gates/readings.py inst target/gates/gate
python3 -I -B benchmarks/gates/readings.py inst target/gates/standing
```

The C1 rounds held each step to this bar:

* every C1 run on all 18 streams is at or below 1.00, and every median is below 1.00;
* C2 and C3 hold;
* no stream is 1.5% or more slower on `inst-next` per pair in time;
* the oracle digest and the packed and length checks are unchanged;
* coverage is not reduced;
* the 0.2 API stays within the declared contract (no unrecorded ABI changes);
* no table is generated or imported.

In the standing, jobs whose code did not change move by up to 4% in both directions. That is the resolution of these short runs. Instruction and cycle counts from `perf stat` over the same binary settle smaller differences ([benchmarks/inst/README.md](../benchmarks/inst/README.md)).
