# Decoder stage measurements

This standalone crate compares two Varcha revisions on the same saved bytes. The timing loop uses Rust's standard library. The product still builds with only its local crates. Windows thread accounting and the optional C client live in benchmark tools. LLVM-C, clang++ and the external [reference checks](../comparison) are development tools. No fixture is linked or executed.

Read the [measured trade-offs and raw samples](results/README.md).

## Reproduce

Use two frozen source directories, a Rust toolchain for Windows x64 MSVC, Python 3.10+ and LLVM 21.1.0. Run the following in a Varcha source root. Substitute your own baseline location. Write outputs below `target`. Each run needs a fresh output directory.

```powershell
$baseline = 'target/perf-baseline39'
$corpus = 'target/inputs'
$llvm = 'C:/LLVM21/bin/LLVM-C.dll'
$cxx = 'C:/LLVM21/bin/clang++.exe'
python -B benchmarks/stages/prepare.py --root $baseline --llvm $llvm --out $corpus
python -B benchmarks/comparison/prepare_cpp.py $baseline $corpus --llvm $llvm --clangxx $cxx
python -B benchmarks/stages/run.py --baseline $baseline --corpus $corpus --native $cxx --out target/pair
python -B benchmarks/stages/prepare.py --root $baseline --probe target/pair/before --resources-only --out target/size-before
python -B benchmarks/stages/prepare.py --probe target/pair/after --compact --resources-only --out target/size-after
```

`prepare.py` compiles the baseline x86 library with all features and one codegen unit. It retains all executable code slices from the emitted AMD64 COFF object, including uncommon functions. The second fixture comes from the existing [mixed Rust workload](../mixed). `prepare_cpp.py` adds a C++ SDK client using the same COFF reader. Compiler relocations remain unapplied. LLVM-C determines instruction lengths independently inside each section. If a standalone one-byte LOCK token appears, it joins the following instruction in that section. The reader rejects missing or oversized partners. Use the independent reference checks to validate these boundaries. Feed **the same directory** to all revisions and comparators. Keep compiler versions, features, optimization flags and hashes together with results.

The C++ fixture and `--native` are optional and independent. Omit `--native` for a Rust-only comparison on any host with prepared inputs. Use `--candidate DIR` to select another source, `--baseline-compact` when both have compact APIs, `--mode decode` to skip derived operations, and `--mode basic` for ordinary-profile compiler streams only. A single checkout can also run the crate directly.

```powershell
cargo run --frozen --release --manifest-path benchmarks/stages/Cargo.toml --features compact -- target/inputs 0 1
cargo run --frozen --release --manifest-path benchmarks/stages/Cargo.toml --features compact -- target/inputs 10 60000 all
```

## Comparability and timing

`run.py` uses the same harness sources, frozen lockfile and Rust release settings on both revisions. Each temporary Cargo workspace points to the chosen local façade with x86, assembly, encoding, information, formatting and relocation. The Windows C++17 client links to each revision's own release C DLL, built with all backends. Both executable and DLL hashes appear in `run.csv`. Hashes of the source trees cover Cargo manifests, the root lock and Rust and C header inputs. Keep the two source trees unchanged during a run.

The standalone arguments are the corpus folder, rounds, minimum operations per timed sample and optional mode. A zero-round pass still exercises every requested stage, compares boundaries and checks full records, summaries, operand expansion, encoding and malformed cases. Timed runs perform the same checks before their hot loops. Each process warms every stage. Stage order rotates and reverses in pairs. The runner executes baseline, candidate, candidate and baseline in that order. Default five rounds yield ten samples per stage and revision. Each sample repeats complete inputs until it reaches the requested workload. Stages never skip a rejected instruction and resume at a guessed length.

* `samples.csv` stores order, input fingerprint, counts, checksums and raw timings. Checksum is per pass. The compiler stream checksum adds `(end_position XOR code) + available`. Matching API checksums must agree across stages, languages, rounds and revisions. The independently supplied widths are checked per instruction before timing. Derived checksums summarize selected outputs such as emitted length. Neither checksum replaces differential or semantic testing.
* `summary.csv` reports medians of elapsed nanoseconds and thread cycles per operation. The ratio is candidate divided by baseline. An empty field indicates a missing API or counter. Use raw samples to check scatter before interpreting small changes.
* `run.csv` records the workload, tool versions, host, source and binary digests, record sizes, stream mix and availability. `bytes` in a partial-input row refers to its source stream. The timing denominator uses failed slices, counting each distinct cut once per pass.

The timer is `Instant` in Rust and `steady_clock` in C++. Windows also supplies [thread cycle counts](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-querythreadcycletime) on the current thread. The counter interval includes the wall-clock reads. It is an OS cycle estimate and can vary with CPU scheduling and frequency. No system profiling settings change. Branch misses, cache misses, retired instructions and peak call-stack depth remain unmeasured.

## Stages

| Group | Timed work |
| --- | --- |
| `raw`, `full`, `reused` | Decode with the x86 backend, the generic immutable façade or the reusable editable output slot respectively. All include full effects. |
| `compact` | Borrowed x86 record from a decoder constructed before timing. A view borrows the input and decoder. |
| `summary`, `scan`, `compact_scan` | Per-instruction backend summary, generic streaming visitor and reusable x86 decoder summary. All include length, location, code, flow and availability. |
| `operands`, `compact_operands`, `expand` | Borrow an already expanded operand slice, materialize compact operands, or produce an editable record. Predecode lies outside these stages. These operations have different output contracts. |
| `analyze`, `usage`, `cpu_flags` | Recompute effects, visit usage or request processor flag information. The ordinary flag workload chooses the Intel i9-13900 P-core, with separately selected named profiles. |
| `intel`, `encode`, `replay`, `from_code` | Format into a bounded buffer, re-encode at original IP, replay original bytes using provenance, or reconstruct a typed form from its code and operands. |
| `typed`, `typed_encode` | Select a form for a typed mnemonic and operands, alone or with encoding. |
| `layout`, `relocate` | Assemble predecoded statements or relocate an input block. Eight instructions include an internal backward target and an external short branch that must widen. Times are divided by eight. |
| `init`, `first`, `compact_init`, `compact_first` | Reinitialize a decoder for a short buffer, alone or with the first instruction. These measure per-buffer setup after warmup. |
| `va_step`, `va_batch1/64`, `va_scan1/64` | C API, one instruction or batches with capacity 1 and 64. Includes record marshaling, validation, cursor updates, the DLL boundary and client checksum. Compare batch sizes for per-call sensitivity. A comparison to Rust also changes the record representation, compiler, linking and enabled backends. |

The default compiler workloads run on x86-64. The mixed and nine-instruction extension inputs additionally exercise Intel and AMD processor masks. Extensions include APX, REX2, BMI2, EVEX, ENDBR64, 3DNow!, x87, CMPXCHG16B and a wide NOP. Unsupported profile forms remain in the measured stream. `structural` covers retained illegal or unavailable encodings. `invalid` uses strict rejection, including an overlong prefix run. `partial` and `truncated` use all nonempty proper prefixes of each mixed instruction and compare streaming versus final-input errors.

## Resource evidence

`resources.csv` records each emitted backend code section. The optional `probe.rs` forces public single-instruction calls in a separate caller object built against a harness rlib. `probe-resources.csv` reports that object's code shape, including helpers moved to the caller by the compiler. Compare whole object totals separately. The `.rdata` total includes all read-only data sections by that name, including constant strings and jump tables. Assembly directives `.seh_stackalloc` and `.seh_pushreg` give local frame allocation and saved-register space in bytes. Blank cells indicate absent unwind records. Calls and jumps count static sites. No estimate here includes peak recursive stack use, alignment by a linker, output buffers, mapped input, full-process RSS or allocator effects.

`timing.rs` is target independent. An additional backend supplies a stream check and stages consuming `Suite`, using its own state, profiles, valid units and errors. The current checked workload set is x86-64.
