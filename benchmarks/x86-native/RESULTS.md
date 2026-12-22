# Native x86-64 API timings

> **Historical snapshot (13 December 2026, Windows x64, `va_step` / `va_format` on pre-redesign records).** Current `rustbox` C ABI timings (Gate C6 Pass at `c7c688c`, 20 December 2026) place `va_x86_decode` batch at `0.815–1.035×` Rust `inst` across all 18 streams and C batch + header + operands at `13.45–15.08` ns/insn on the floating streams (`0.33–0.50×` Zydis 5.0.0 visible operands). See [benchmarks/zydis/README.md](../zydis/README.md#current-standing-on-rustbox-gates-c4-and-c6), [benchmarks/inst/README.md](../inst/README.md#current-standing-on-rustbox) and [benchmarks/c4/README.md](../c4/README.md#current-standing-on-rustbox).

On the compiled Rust stream the median time for Varcha to decode and return an Intel listing fell from **975.59 to 793.11 ns per instruction**. The C interface checks the original instruction on every formatting request. The earlier implementation counted formatted bytes and then rendered the text. The revised path formats once into 128 bytes of local storage for short listings and falls back to a checked count and render for longer ones. An undersized caller buffer stays untouched.

Zydis led both tasks on this sample. Its record request took 104.96 ns per instruction against 287.86 for Varcha. Varcha includes effects, Zydis returns decoded operands and Capstone formats text even when the caller only wants a record. The [method and acceptance counts](README.md) detail those differences. See the [separate Rust comparison](../X86.md) for iced and yaxpeax.

## Results

The table shows median nanoseconds per instruction on one Windows x64 i5-9600KF host, using 14 rotated rounds per row on 13 December 2026. **Earlier** refers to Varcha's previous listing path. The other seven columns come from the second run, using Capstone 5.0.9, Zydis 4.1.1 and LLVM 21.1.0. Lower values are faster.

| Stream | Common | Earlier | Varcha text | Zydis text | Capstone text | LLVM text | Varcha record | Zydis record | Capstone record |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Integer sequence | 40,960 | 885.51 | 725.78 | 158.75 | 181.55 | 275.43 | 278.95 | 102.40 | 217.00 |
| Compiled Rust | 282 | 975.59 | 793.11 | 174.71 | 209.11 | 298.46 | 287.86 | 104.96 | 239.52 |
| Scalar ADD addressing | 6,098 | 1326.73 | 916.73 | 212.63 | 300.19 | 455.96 | 268.50 | 109.59 | 341.02 |
| EVEX 0F | 4,627 | 1689.76 | 1327.75 | 267.55 | 313.44 | 479.63 | 466.38 | 155.97 | 359.56 |
| EVEX 0F38 | 5,698 | 1723.19 | 1362.61 | 272.61 | 315.08 | 489.24 | 471.79 | 152.92 | 359.00 |
| EVEX 0F3A | 1,381 | 1789.99 | 1422.62 | 323.90 | 390.40 | 608.22 | 483.81 | 165.98 | 445.18 |
| x87 and WAIT | 476 | 802.20 | 674.93 | 155.76 | 163.48 | 248.70 | 271.54 | 106.05 | 199.96 |
| Hints and lock elision | 1,696 | 1062.49 | 1105.16 | 212.00 | 221.85 | 306.36 | 380.01 | 112.97 | 252.60 |

The hint subset got slower in all four listing paths, including Zydis from 168.78 to 212.00 ns. These were two separate runs on a shared machine. Load and clock speed can vary. The table cannot isolate the effect of one code change. EVEX maps 5 and 6 have zero common rows. Only 1,696 of 12,096 hints and 61,218 of 73,907 overall input occurrences entered timing.

## Audit trail

The [earlier](baseline/) and [revised](inline/) directories contain 784 raw samples each and matching preflight, version and workload data. Source bytes, length fingerprints, all 19,670 path exclusions, common membership, pass counts, order and engine-local checksums matched across runs. Checksums cover the fields the harness consumes. They cannot establish semantic agreement or full text equality.

The manifests replace local paths with `{root}`, `{work}`, `{llvm}` and `{out}` for the repository, external build tree, LLVM installation and result directory. Each records the SHA-256 of the detailed exclusions file. The [runner](run.py) reconstructs that file locally from the pinned inputs.
