# Packed x86 record timings

This standalone crate times `CompactDecoder::decode_inst`, which returns the 48-byte packed [`Inst`](../../backends/x86/src/inst.rs) with every explicit operand readable. It compares iced and yaxpeax on the same saved compiler streams. Reference engines live only in this workspace. Before timing, every engine must reproduce the saved instruction boundaries. Every Varcha record must also equal the full decoder's output, effects excepted.

```powershell
python -B benchmarks/stages/prepare.py --root target/perf-baseline39 --llvm C:/LLVM21/bin/LLVM-C.dll --out target/inputs
python -B benchmarks/comparison/prepare_cpp.py target/perf-baseline39 target/inputs --llvm C:/LLVM21/bin/LLVM-C.dll --clangxx C:/LLVM21/bin/clang++.exe
python -I -B benchmarks/comparison/prepare_holdout.py target/perf-baseline39 target/inputs --llvm C:/LLVM21/bin/LLVM-C.dll
cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml -- target/inputs 7 300000
```

Check equality first, then time:

```powershell
cargo run --offline --release --manifest-path benchmarks/inst/Cargo.toml --bin check -- target/xed-inventory/inputs.tsv 2000000
```

`check` compares `decode_inst` with the full decoder for each XED witness at three addresses and for seeded random inputs. It covers eight profiles, including strict, early 16-bit and Knights Corner, under both finality states. It fails on any difference.

The timing arguments are the input folder, rounds and the minimum instructions per sample. Each round rotates and alternates the engine order. The output gives the median, minimum and maximum ns per instruction. `VARCHA_BENCH_EXPERIMENT=1` skips the record equality check for experiments that stub fields. Boundaries are still checked.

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

Windows x64, Intel Core i5-9600KF, rustc 1.100.1, one codegen unit, seven rounds. The process ran at high priority, pinned to one core with `start /high /affinity 0x20`. Other build jobs ran on the remaining cores. Within each cell, the spread between minimum and maximum stayed within about 2%.

| Stream | iced | yaxpeax | compact | inst | inst, saved widths |
|---|---:|---:|---:|---:|---:|
| Mixed Rust | 8.63 | 9.18 | 9.97 | 22.60 | 18.38 |
| Rust backend | 14.96 | 17.74 | 14.19 | 32.79 | 27.43 |
| C++ client | 10.93 | 13.06 | 11.87 | 27.35 | 22.33 |
| Held-out Rust | 15.19 | 17.87 | 13.40 | 30.83 | 25.46 |

Before this change, the generic editable record took 82 to 87 ns on the three compiler streams. The packed record is 2.6 to 3.1 times faster, but it does not yet meet gate C1. Pinned bisection on the earlier version split the cost above compact recognition into the following parts:

* operand fill, 4.5 to 8 ns
* availability and flow, about 4 ns
* the stored mnemonic, now removed, about 7 ns
* a call to the out-of-line finishing code, now inlined

Advancing by the record's length adds a loop-carried dependency worth 4 to 5 ns. The `inst, saved widths` column removes it.

The equality checks covered 24,598,228 successful decodes and 10,919,884 matching errors. The inputs were the XED witnesses at three addresses and 2,000,000 random inputs, under eight profiles and both finality states.

## C interface

[`c_bench.c`](c_bench.c) decodes each stream through `va_x86_decode` in batches of 64. It times decoding alone, and decoding plus `va_x86_inst_header` and `va_x86_inst_operands` on every record. Build it against the release `varcha.dll` and run it pinned as above. Same host and run conditions as the table above, ns per instruction:

| Stream | Rust `inst` | C batch | C batch with header and operands |
|---|---:|---:|---:|
| Mixed Rust | 22.60 | 22.17 | 47.66 |
| Rust backend | 32.79 | 32.46 | 60.91 |
| C++ client | 27.35 | 26.05 | 52.15 |
| Held-out Rust | 30.83 | 29.31 | 57.13 |

The C batch path costs the same as the Rust loop, within measurement spread. Reading the header and operands adds two calls and an operand conversion per record. The [Zydis comparison](../zydis/README.md) recorded 51.12 to 57.94 ns for Zydis full decoding on an earlier run. A matched same-host comparison needs the pinned Zydis 4.1.1 and Zycore-C 1.5.2 source archives, which are not present on this host.

