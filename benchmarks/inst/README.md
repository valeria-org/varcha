# Packed x86 record timings

This standalone crate times `CompactDecoder::decode_inst`, which returns the 48-byte packed [`Inst`](../../backends/x86/src/inst.rs) with every explicit operand readable. It compares iced and yaxpeax on the same saved compiler streams. Reference engines live only in this workspace. Before timing, every engine must reproduce the saved instruction boundaries. Every Varcha record must also equal the full decoder's output, effects excepted.

```powershell
python -B benchmarks/stages/prepare.py --root target/perf-baseline39 --llvm C:/LLVM21/bin/LLVM-C.dll --out target/inputs
python -B benchmarks/comparison/prepare_cpp.py target/perf-baseline39 target/inputs --llvm C:/LLVM21/bin/LLVM-C.dll --clangxx C:/LLVM21/bin/clang++.exe
python -I -B benchmarks/comparison/prepare_holdout.py target/perf-baseline39 target/inputs --llvm C:/LLVM21/bin/LLVM-C.dll
cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml -- target/inputs 7 300000
```

The arguments are the input folder, rounds and the minimum instructions per sample. Each round rotates and alternates the engine order. The output gives the median, minimum and maximum ns per instruction. `VARCHA_BENCH_EXPERIMENT=1` skips the record equality check for experiments that stub fields. Boundaries are still checked.

| Job | Work per instruction |
|---|---|
| `iced`, `yaxpeax` | Native decode into a reused record |
| `iced+ops` | Native decode, then each operand kind and register plus memory and immediate fields |
| `compact` | Varcha compact view without operands |
| `inst` | Varcha packed record with all explicit operands |
| `inst+ops` | Packed record, then all operands expanded to `Operand` values |
| `inst-widths` | As `inst`, advancing by the saved widths to remove the loop-carried length dependency |
| `full` | Generic editable `Instruction` with effects |

## 14 December 2026

Windows x64, Intel Core i5-9600KF, rustc 1.100.1, one codegen unit, seven rounds. Other build jobs ran on the host, so treat these as indicative.

| Stream | iced | yaxpeax | compact | inst | full |
|---|---:|---:|---:|---:|---:|
| Mixed Rust | 9.63 | 10.08 | 11.64 | 26.20 | — |
| Rust backend | 15.12 | 17.88 | 14.85 | 36.23 | 87.14 |
| C++ client | 11.02 | 13.66 | 12.31 | 30.38 | 81.79 |
| Held-out Rust | 15.88 | 18.36 | 13.81 | 34.30 | 86.11 |

The packed record is 2.5 to 3 times faster than the generic record but does not yet meet gate C1. Bisection on the Rust backend stream split the remaining cost above compact recognition into roughly 7 ns of record assembly, 8 ns of operand fill and 7 ns for the mnemonic lookup in the version that stored it. The record now computes its mnemonic on request.

The equality checks covered 24,598,228 successful decodes and 10,919,884 matching errors. The inputs were the XED witnesses at three addresses and 2,000,000 random inputs, under eight profiles and both finality states.
