# Legacy EVM decode comparison

> **Historical internal snapshot (13 December 2026, Windows x64).** On current `rustbox` (P-core 3, 22 December 2026), `varcha-compact` runs in `3.15–3.16` ns/insn (`0.16–0.22×` `evm-disassembler`, `1,390–1,548` MB/s) and `varcha-inst+print` runs in `83.41–96.64` ns/insn (`0.48–0.49×` `evm-disassembler+fmt`, `0.70–0.73×` Capstone 6 `iter`). See [../vm/README.md](../vm/README.md#evm-median-nsinsn).

## Reproduction

The driver uses Python 3.11+, rustc and the standard libraries. It reads these external inputs locally.

* A previous Varcha tree with matching core types. This run used `perf-baseline39`. The SHA-256 of `backends/evm/src/lib.rs` was `7714204b8d5052d755622b4e6e86af7dd0fbfffbf332c56e89dd8887dc374309`.
* [Execution specifications at c6b1895](https://github.com/ethereum/execution-specs/tree/c6b189512483884d9cf10faef40bd186703a0803) with the eleven [pinned listings](../../coverage/evm.csv) and [stack descriptors](https://github.com/ethereum/execution-specs/blob/c6b189512483884d9cf10faef40bd186703a0803/packages/testing/src/execution_testing/vm/opcodes.py).
* The five [legacy contract fixtures](https://github.com/valeria-org/architectura/tree/a89a10c2ad9cbc7877f8fcbb0df2f8b7b671590b/architectura/tests/evm/fixtures) also used by the backend tests. `run.py` verifies the SHA-256 of each byte stream. Input bytes are decoded as data. The driver never executes bytecode or reference Python.

```sh
python3 benchmarks/evm/run.py OLD_TREE EXECUTION_SPECS FIXTURE_DIR
python3 benchmarks/evm/run.py OLD_TREE EXECUTION_SPECS FIXTURE_DIR --cycles 12 --out local.csv
```

The first command performs correctness and footprint checks. The second repeats those checks before timing. The driver compiles the archived and current all-feature EVM crates with distinct names against one core crate, with `-Copt-level=3 -Ccodegen-units=1`. The Rust executable compares complete records, unchanged state, precise errors, summary fields, expansion, operand views, effects, names, formatting and canonical encoding.

The differential covered 197,120 grid inputs across 11 forks, 256 leading bytes, lengths 0 through 34 and both finality settings. It also checked 520,762 steps over all five contracts under every fork and both finality settings, plus 36 invalid-profile cases. Independently, the pinned declarations agreed on 2,816 classifications, including 1,556 active names and stack descriptors. Unknown bytes trap. Byte FE represents the explicit INVALID trap. The external check covers opcode assignments, width, the availability and trap conventions, and active stack behavior. It makes no claim about gas or execution semantics.

## Measurements

Windows x64, Intel Core i5-9600KF, rustc 1.100.1, 13 December 2026. These are local medians of 12 samples per kernel in nanoseconds per instruction. See [the samples](results.csv) for the raw elapsed times. For each row divide `ns` by `instructions * repetitions` before taking the median. The machine was shared and the process was unpinned.

Each cell lists archived full decoder / revised full decoder / compact decoder. Formatting and encoding use the full editable record. The last row measures compact decode followed by immediate expansion.

| Output consumed | Contracts | Opcode grid | Short PUSH |
|---|---:|---:|---:|
| Length and code | 17.58 / 8.05 / 2.62 | 15.47 / 4.30 / 2.67 | 17.92 / 6.01 / 2.03 |
| Retained record | 27.66 / 13.66 / 3.56 | 26.29 / 8.69 / 3.63 | 28.70 / 12.27 / 4.52 |
| Retained summary | 20.16 / 9.25 / 3.31 | 19.44 / 4.79 / 3.34 | 21.93 / 7.60 / 4.04 |
| Borrowed payload | 17.94 / 8.70 / 4.76 | 15.89 / 4.27 / 3.12 | 18.35 / 6.87 / 5.05 |
| Effects | 28.13 / 14.07 / 3.14 | 27.09 / 8.75 / 3.18 | 29.38 / 13.14 / 5.60 |
| Decode and format | 75.96 / 60.21 | 111.12 / 92.31 | 583.56 / 552.97 |
| Decode and encode | 50.30 / 32.93 | 43.95 / 26.46 | 63.95 / 48.02 |
| Expand immediately | 13.68 | 8.81 | 12.64 |

A pass through the contracts has 23,671 instructions across WETH9, USDC proxy, ZeroEx proxy, Uniswap V3 router and Seaport 1.1. The opcode grid repeats all 256 bytes with complete payloads 64 times. Short PUSH comprises 528 independent final buffers, covering every missing suffix of PUSH1 through PUSH32. All timed cases use Osaka. Each kernel warms up once. Samples use at least 40,000 instructions and alternate forward and reverse order with rotation. Kernels return the same checked digest of IDs and instruction boundaries. Retained outputs pass through `black_box` by reference. In the raw loop the compiler may discard all unused fields. Formatting reuses a reserved string and encoding includes failures for unavailable bytes.

## Memory and compiler output

An editable instruction occupies 304 bytes, the borrowed instruction 32 bytes, its decoder 4 bytes, and the common summary 40 bytes. A static 1,024-byte lookup projects four fields from the explicit descriptors. The fourth byte packs the two stack counts. Both are range checked during constant evaluation. This trades an additional byte per entry for querying effects without looking up a name. The full decoder permits cross-crate inlining so a caller can discard unobserved fields.

The Windows x64 probe links the same retained-summary consumer separately with each decoder. The table shows PE section virtual sizes and the scanner's local frame in bytes. The frame sums the compiler's `.seh_stackalloc` and saved-register annotations. It excludes callees and the return address. PE sizes include shared runtime code and data. A larger application may have different inlining and linker behavior.

| Consumer | .text | .rdata | Scanner frame |
|---|---:|---:|---:|
| Archived full | 89,144 | 34,234 | 536 |
| Revised full | 88,360 | 35,090 | 168 |
| Compact summary | 86,536 | 32,274 | 168 |

In this compiler output the archived loop calls `decode`, the revised full loop calls `opcode`, and compact scanning initializes the decoder before entering the loop. The other call in each probe handles a failed unwrap. No hardware counters were collected. These measurements compare Varcha revisions only.
