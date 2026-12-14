# Vector mnemonic lookup from a native SDK

The C API used to walk the x86 vector recipes every time a consumer requested a mnemonic. It now builds the [same sorted index used in Rust](../../backends/x86/VECTOR-SELECT.md) once in static storage. Both C entry points share it. The C++ and Python bindings reach those entry points. The change leaves decoding, profile checks and selection among eligible encodings alone.

## Results

Windows x64, Intel Core i5-9600KF, rustc 1.100.1, x86_64-pc-windows-msvc, Clang 21.1.0, ordinary release DLLs. Each stage has ten pairs of fresh processes. Pair order alternates. The C++17 probe prepares the operands and profile, then measures the first call and the average of 48 further calls. The table shows medians of those ten measurements. Process launch, DLL loading and the final byte check are outside the timer. A separate SDK check and Arm guest were active during this run. [Samples](samples.csv) include nanoseconds and result codes.

| Direct C operation | Earlier first (ms) | Indexed first (ms) | Earlier warm (µs) | Indexed warm (µs) |
| --- | ---: | ---: | ---: | ---: |
| Resolve VaDdPs | 3.127 | 7.665 | 2,910.312 | 0.773 |
| Select VADDPS ymm2, ymm3, ymm4 | 3.416 | 7.737 | 3,037.849 | 3.100 |
| Resolve VCMPEQ_OSPS | 6.119 | 8.417 | 6,812.979 | 1.212 |
| Reject vaddpsx | 2.757 | 7.443 | 2,716.105 | 0.714 |

One-shot calls pay for construction. Repeated calls share the IDs even when they request different forms, masks or profiles. These samples cover single-threaded latency. A separate eight-thread test checks simultaneous lookups for correctness.

The [SDK audit](../../tools/check_vector_witnesses.py) also ran against the two release DLLs through the same Python source. Both replayed all 129,862 witnesses and selected the same 93,527 vector inputs across 3,614 IDs. Both reported 581 width requirements, 4,609 changed IDs and 3,359 shorter encodings. One full audit consumed 531.9 CPU seconds before and 33.8 after. Elapsed times were 599.2 and 58.5 seconds respectively. Host load varied between these two runs. Those totals include all Python checks, the TSV, encoding and decoding.

| Resource | Earlier | Indexed |
| --- | ---: | ---: |
| DLL bytes | 1,840,640 | 1,865,728 |
| PE .text virtual bytes | 1,314,344 | 1,337,992 |
| PE .data virtual bytes | 584 | 15,128 |
| PE .data on disk | 512 | 512 |
| va_x86_vector_lookup frame | 280 | 280 |
| va_x86_select_vector frame | 1,688 | 1,688 |

The owner uses 14,464 bytes plus the lock and alignment. The lookup helper frame is 136 bytes. The in-place accessor uses 72 bytes, the builder 824, and the borrowed lookup 248. These are individual local stack allocations and pushed registers from compiler directives, excluding return addresses and transitive calls. A discarded `OnceLock` prototype required a 28,984-byte local initializer frame and a 1,879,552-byte DLL. Initializing under an exclusive lock in zero-initialized storage avoids those copies. Later lookups take a shared read lock.

The two measured DLL SHA-256 values were `4caca21d751c8f625813e66b151d51d8dbab933270274fa0e042cc839df45cee` and `01b6e83286fbb158b3eff5c63291570e6f9ab15d103149c67e4afac5157a1c50`. These identify the measured builds. Toolchain, paths and source changes can change the hashes.

## Reproduction

Build both revisions in separate directories with the same toolchain, ABI and release flags. For example, from each tree run `cargo build --frozen --release -p varcha-c`. Point the runner at the directories containing the DLLs. It uses the current import library, places a copy of the same probe beside each DLL in a temporary directory, and checks that each pair returns the same result. The sample instructions are data only.

```powershell
python -I -B benchmarks/vector-index/run.py $before $after target/lookup.csv
```

With a matching wheel installed for each revision, run the ABI checks and [XED witness audit](../../backends/x86/VECTOR-SELECT.md#xed-witness-audit). The first bypasses Python's lookup cache. It compares all 1,344 canonical names and 407 aliases against candidate enumeration, ordering, width rules and implicit controls. It also checks short buffers and 1,757 rejected inputs through both C entry points, including invalid UTF-8.

```powershell
python -I -B benchmarks/vector-index/check.py
python -I -B tools/check_vector_witnesses.py target/xed-inventory/witnesses.tsv
cargo test --frozen --release -p varcha-c --lib concurrent_vector_lookup
```

Measure the linked DLL before any additional compiler probes. To inspect frames, emit assembly separately with one code generation unit, all x86 features and the ordinary optimized C binding. Supply the two emitted assembly files to the resource reporter. The reported frames above used rustc directly with `--crate-type=rlib --edition=2024 -Copt-level=3 -Ccodegen-units=1 --emit=asm`, linking against the release dependency rlibs. The following Cargo commands give a corresponding local probe. Frame sizes can vary with linkage, compiler and source revision.

```powershell
cargo rustc --frozen --release -p varcha-x86 --all-features --lib -- -Ccodegen-units=1 --emit=asm
cargo rustc --frozen --release -p varcha-c --lib -- -Ccodegen-units=1 --emit=asm
python -I -B benchmarks/vector-index/resources.py $dll $x86Assembly $cAssembly
```
