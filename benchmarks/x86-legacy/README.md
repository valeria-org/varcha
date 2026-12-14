# Compact decoding for 16-bit and 32-bit x86

The [paired legacy results](PAIRED.md) cover a later prefix lookup, compact summary projection and x87 path. Add `--paired` to compare both summary revisions and full decoders and to include the i386 floating-point workloads and checksum columns.

## Comparing older scalar prefix coverage

For baselines predating redundant scalar F2/F3 support, add `--scalar-repeat` to the commands below or to `benchmarks/comparison/compare_revision.py`. Both tools still require identical outcomes by default.

```sh
python3 benchmarks/x86-legacy/run.py FROZEN_TREE PRIOR_TREE --audit --scalar-repeat
python3 benchmarks/comparison/compare_revision.py FROZEN_TREE ../iced/src/UnitTests/Intel --all-features --wide --scalar-repeat
```

The opt-in [control](../comparison/prefix_controls.rs) applies only to archived `Unsupported` results on selected scalar forms with F2/F3. It replaces each such prefix with the effective segment prefix, using ES if there was none. This preserves prefix length, REX cancellation, relative targets, partial fields and the 15-byte limit. The archived decoder must then agree with the new outcome, restoring only the original bytes, segment and last repeat modifier. Successful archived records and all other error classes still compare directly. The runners print the number of substituted controls. This check is separate from the independent iced workload.

Use `--redundant-selectors` for a baseline predating the SSE and HRESET extension. This replaces only redundant 66 bytes on the affected forms with the effective F2/F3 selector, keeping all other bytes and positions unchanged. The two switches are independent. `prefix_controls` counts substitutions for both.

## Method

The [runner](run.py) builds three Varcha revisions and the [pinned iced fork](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33). It uses the existing comparison workspace's frozen Cargo graph to build only iced and its decoder dependencies. Product builds are unchanged. Only the comparison driver needs the external checkout.

Run from the Varcha root with two source snapshots whose core types agree with the checkout. The first is a frozen implementation using the general reader. The second is the immediately preceding compact version with acceleration for long mode. The driver prints the SHA-256 of each x86 source tree, hashing filenames relative to `backends/x86/src` in lexical order, a zero separator per filename, and each file's LF-normalized Rust source.

```sh
python3 benchmarks/x86-legacy/run.py FROZEN_TREE PRIOR_TREE
python3 benchmarks/x86-legacy/run.py FROZEN_TREE PRIOR_TREE --cycles 16 --out local.csv
```

Python 3.11+, rustc, Cargo, Git, clang and llvm-objcopy must be on PATH. The iced checkout lives beside Varcha. The run below used clang and LLVM 21.1.0, rustc 1.100.1, x86-64 Windows and a Core i5-9600KF. The input byte streams and the compiler output are consumed as data. The runner never executes the decoded bytes.

## Correctness gates

The driver compares all 256 primary and 0F opcode values with 24 prefix sequences and 12 following bytes, in 16- and 32-bit modes, both normally and with strict encoding plus CMOV disabled. For each combination it checks a complete buffer and a rotating non-final cut. The 1,179,648 cases compare errors, availability, flow, instruction contents, summary and physical fields against the frozen reader.

All eight timing streams are checked before measurement. The three fixture families come from [iced's Decoder test directory](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder). The driver verifies input hashes and selects the same rows in every run. Entries requiring explicit decoder options are excluded up front.

* Addressing uses all `Add_rm` rows in each MemoryTest. Compare segment-independent base, index, active scale and displacement modulo address width.
* Arithmetic includes ADD, OR, ADC, SBB, AND, SUB, XOR, CMP, INC, DEC, IMUL and TEST forms in DecoderTest, including memory LOCK and HLE combinations.
* Branches include the relative J and CALL families in DecoderTest. Compare target addresses, including prefixes changing the instruction-pointer width.
* Compiler streams are the complete .text sections of [four C loops](input.c) compiled with clang `-O2 -march=i386` and either `-m16` or `-m32`. These use the compiler's 32-bit C data model in both modes.

The 4,127 instructions agreed on boundaries and constant spans with iced. All applicable near-branch targets and address-family operands also matched. Every full record and expanded compact view was compared with the frozen decoder. None of the selected inputs is removed after decoding. The timing loop receives contiguous bytes without advance knowledge of instruction lengths.

### Optional prefix and alias audit

```sh
python3 benchmarks/x86-legacy/run.py FROZEN_TREE PRIOR_TREE --audit
```

The additional [checker](audit.rs) links the previously built PRIOR_TREE and current libraries into a separate process. It compares complete records, error classification and needed byte counts, compact expansion, operands, physical spans and summaries. It runs after the ordinary checks and before any requested timings. The timed executable and input streams are unchanged.

Revision G and the combined legacy and alignment changes agreed on 4,535,376 additional cases. These checks cover regression parity. The independent iced gate above remains separate.

| Cases | Scope |
|---:|---|
| 3,046,320 | UD2 and 0F BA across maps, including reserved selectors, REX and short buffers |
| 610,080 | Near transfers and loop families, including AMD branch policy, BND and IP wrapping |
| 393,600 | LOCK, HLE, segment and address selectors |
| 262,656 | Alignment forms with repeated overrides, truncation and reserved NOP policy |
| 222,720 | Individual and combined historical 16-bit aliases, including mixed REP and P5_REP |

## Results

The [raw samples](results.csv) include instruction counts, passes and elapsed nanoseconds. Each cell below is the median of 16 samples in nanoseconds per instruction. Divide `ns` by `instructions * passes` before taking the median. Each path warms up once per consumer. Samples use at least 65,536 instructions. The runner rotates and reverses the order of paths while alternating consumers. These are local measurements on a shared, unpinned machine.

The ID consumer checks availability and consumes instruction boundaries and engine-specific code IDs. The record consumer additionally makes each complete output observable by reference. Frozen and Full use the old and current `decode_fields` APIs. Prior and Compact use the preceding and current `CompactDecoder::decode`. Summary calls `summary_at` directly. Expand includes immediate expansion of the current compact record. Iced uses `decode` and IcedReuse uses `decode_out`. Different record shapes carry different information.

On the compiler streams, retaining only IDs and boundaries reduced compact time from 172.31 to 13.90 ns for 16-bit code and from 156.45 to 11.39 ns for 32-bit code. Iced remained faster on all eight streams. Explicit prefixes remain relatively expensive, particularly arithmetic instructions with HLE and LOCK. The full editable decode and immediate expansion cost much more than retaining the compact view.

### IDs and boundaries

| Stream | Frozen | Full | Prior | Compact | Expand | Summary | Iced | IcedReuse |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| address16 | 173.46 | 76.47 | 162.19 | 12.20 | 86.35 | 12.43 | 9.54 | 9.69 |
| arithmetic16 | 211.28 | 88.13 | 195.92 | 17.54 | 101.49 | 17.63 | 10.85 | 10.81 |
| branch16 | 221.46 | 86.04 | 193.30 | 16.67 | 99.90 | 16.72 | 9.45 | 9.72 |
| compiler16 | 188.52 | 79.04 | 172.31 | 13.90 | 92.23 | 14.48 | 11.06 | 11.77 |
| address32 | 172.56 | 75.07 | 161.77 | 11.70 | 85.90 | 11.39 | 8.37 | 8.47 |
| arithmetic32 | 209.18 | 92.37 | 198.10 | 18.19 | 102.14 | 17.82 | 10.73 | 10.54 |
| branch32 | 218.71 | 83.81 | 190.88 | 16.68 | 96.15 | 15.32 | 9.96 | 10.21 |
| compiler32 | 178.89 | 73.71 | 156.45 | 11.39 | 83.28 | 11.29 | 7.64 | 7.88 |

### Retained records

| Stream | Frozen | Full | Prior | Compact | Expand | Summary | Iced | IcedReuse |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| address16 | 184.35 | 85.82 | 166.64 | 14.26 | 86.56 | 17.12 | 12.35 | 9.80 |
| arithmetic16 | 224.52 | 103.56 | 197.20 | 20.48 | 99.77 | 21.39 | 12.97 | 11.04 |
| branch16 | 231.74 | 95.60 | 189.37 | 20.25 | 96.06 | 20.87 | 11.25 | 9.66 |
| compiler16 | 199.76 | 89.35 | 177.10 | 16.82 | 89.07 | 18.39 | 12.31 | 11.53 |
| address32 | 183.10 | 85.53 | 165.24 | 13.52 | 85.85 | 16.48 | 11.42 | 8.61 |
| arithmetic32 | 227.76 | 103.44 | 201.42 | 21.34 | 102.83 | 21.48 | 12.94 | 10.71 |
| branch32 | 230.56 | 98.00 | 193.60 | 20.46 | 98.20 | 21.34 | 11.49 | 10.33 |
| compiler32 | 185.84 | 82.52 | 156.70 | 13.86 | 83.18 | 15.97 | 9.50 | 7.86 |

## Representation and code size

The decoder keeps the same 48-byte compact view, 40-byte summary and 304-byte editable instruction on this host. Iced's instruction occupies 40 bytes. A small width index projects 16- and 32-bit sizes and tail lengths from the existing recipe cache. Address recognition shares the long-mode displacement table for 32-bit addressing. Lazy expansion uses the common scalar operand loop and the ordinary memory reader for either address width. Branch targets use the effective instruction-pointer width, independently of address-size override. Early 8086 aliases, unhandled prefix combinations and operand-dependent validation remain on the existing general path.

The Windows x64 probe links each client separately and measures virtual PE section sizes. Varcha retains a summary on each step. The iced client retains an instruction. The frame sums the compiler's `.seh_stackalloc` and saved-register annotations for the scan function. It excludes callees and the return address. Linker settings, included engine features and shared runtime code affect these sizes.

| Probe | .text bytes | .rdata bytes | Scanner frame bytes |
|---|---:|---:|---:|
| Frozen | 256,440 | 123,682 | 504 |
| Prior | 256,984 | 130,898 | 264 |
| Current | 259,640 | 136,050 | 264 |
| Iced | 173,240 | 68,914 | 1,128 |

The revised scanner's assembly calls the legacy recognizer and retains `extended_summary` as a fallback. The scanner frame is unchanged from the prior compact client. Relative to that client the probe adds 2,656 bytes of code and 5,152 bytes of read-only data. No hardware counters were collected.

## Historical profiles

The timings here precede a correctness fix for the optional UMOV
interpretation of 0F 10 and 0F 11. The ordinary profiles measured above
use SSE for these bytes. With UMOV enabled in 16- or 32-bit mode, the
[legacy recognizer](../../backends/x86/src/read/compact/legacy.rs) now
routes the historical 0F map to the full selector. The [compact tests](../../backends/x86/tests/compact_legacy.rs)
check the change of meaning and width. The [historical tests](../../backends/x86/tests/historical.rs)
exercise the address and operand-size combinations for every ModRM byte.

## Source digests

| Snapshot | SHA-256 |
|---|---|
| Frozen, perf-baseline39 | `878979fbd6038f67c8498d6a7340f97fce84768d16af5b503a800a1d75e47683` |
| Prior, revision G | `e6bb4e203019f030de1ec97e00f282ede0a1db64a22a5ded3c4ae536bc41ef6e` |
| Current | `31364615a158ccdbfda56f6c669ac66b5465a5c5da6c23b022f6b38317f9f546` |
