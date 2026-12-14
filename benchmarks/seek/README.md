# Checking instruction boundaries

Rust `Decoder::seek` previously decoded and discarded each expanded instruction. Python used a separate native call and Python object per instruction. Both now share the Rust `checkpoint_at` operation with `va_seek` in C and `decoder::seek` in C++17. The chosen compact reader checks every instruction before the requested boundary. A seek never accepts an interior offset or skips a bad word. Full lookahead is available, even when the requested offset lies inside the last instruction. State changes only after success.

## Rust measurements

Windows x64, Core i5-9600KF, Rust 1.100.1, release build of the C package and its Rust facade with `all,std`. The [harness](bench.rs) seeks to the end of each stream 256 times per process and compares the full checkpoint against an ordinary expanded pass. The [two input streams](../snapshots/README.md) each contain eight instructions repeated 128 times. The harness warms both programs in separate runs. Sixteen pairs alternate revision order. Entries are ns per instruction scanned, with the minimum and maximum across processes. These hot repeated loops measure validation cost. They do not measure random access across a large binary, or any language crossing costs.

| Stream | Expanded median | Range | Compact median | Range |
|---|---:|---:|---:|---:|
| AMD64 | 65.183 | 62.952–71.433 | 6.628 | 6.570–7.857 |
| AArch64 | 35.833 | 35.290–39.482 | 11.134 | 10.998–11.973 |

The Rust decoder remained 112 bytes. The C++ cursor now stores an extra 64-bit base IP. The standalone benchmark pulls compact decoding into the executable alongside expanded decoding. PE virtual `.text` increased from 467,400 to 478,824 bytes and `.rdata` from 204,238 to 209,934 bytes. The compiler reserved 904 bytes in the harness's main function in both builds. This excludes callees. No hardware counters were collected.

Run `python -I -B benchmarks/seek/compare.py` to check [the samples](times.csv). Pass `--baseline OLD --current NEW --csv RESULT.csv` to run the harness against two local source trees with the same backends. The [Rust differential tests](../../crates/disasm/tests/seek.rs) check every proposed position and byte cut over doubled parity examples with both input finalities, plus wraparound, profile errors, truncation and invalid encodings.
