# Mixed x86-64 compiler input

From the Varcha root, run `python benchmarks/mixed/build.py` before the
[comparison](../README.md). It writes `target/benchmarks/x86-mixed.bin`.
The only prerequisites are Python 3 and rustc with the
`x86_64-pc-windows-msvc` target installed. The reference build used
rustc 1.100.1 (`20ddd0171`, LLVM 23.1.5). The script checks the number of
sections and SHA-256 before writing, so different compiler output fails the
build instead of silently changing the input.

[The original Rust fixture](workload.rs) contains ten standalone functions
covering decimal and variable-length integer parsing, calendar arithmetic,
sorted insertion and search, a histogram, audio gain, fraction reduction,
bitset iteration and network-order counter conversion. The build uses a
generic x86-64 CPU, size optimization, one codegen unit and aborting panics.
There is no linker step. The extractor concatenates every nonempty code
section in COFF table order, exactly once. Compiler bounds checks, calls,
trap instructions and raw relocation fields stay intact. No execution,
padding, instruction filtering or repetition is involved.

The reference input contains 857 bytes and 282 instructions. Varcha,
iced-x86 and yaxpeax-x86 agreed on every end offset, including all ten
section ends. The stream covers 74 distinct iced code IDs and 44 mnemonics.
The FNV-1a 64 hash is `5eaebad99d9173f2` and the SHA-256 is
`08300eae7e2e17033b224a1126ce6f8154cab7b9e3399b8658f087f9dc5ad33b`.

This is a small scalar workload. It gives each emitted instruction equal
weight, including cold paths. It cannot represent a large binary's cache
behavior, SIMD mix or dynamic execution frequencies.
