# Varcha benchmark and reference data

This orphan branch holds the inputs that Varcha's benchmarks, equality checks and fuzzer read from `target/`, which git does not track. Varcha is incomplete and unreleased; see `STATUS.md` on `main`. This data is available under the same [MIT license](https://github.com/valeria-org/varcha/blob/main/LICENSE) as Varcha, copyright (c) 2026 Valeria Research Institute. Everything here is derived data: code compiled from Varcha's own sources, and decoder or assembler output.

Restore it into a checkout of `main`:

```sh
git fetch origin bench-data
git worktree add ../varcha-bench-data bench-data
cd ../varcha-bench-data && sha256sum -c SHA256SUMS && (cd x86/perf-baseline39 && sha256sum -c SHA256SUMS)
```

Then copy each folder to the path in the table, relative to the `main` checkout.

| Folder | Copy to | Contents and origin |
|---|---|---|
| `x86/inputs` | `target/inputs` | The four pinned x86-64 streams (`mixed`, `backend`, `cpp`, `holdout`) as `.bin` with `.widths` (one length byte per instruction), plus `corpus.csv` with their hashes and `resources.csv`. Built from `x86/perf-baseline39` with rustc 1.100.1 and LLVM 21.1.0 by `benchmarks/stages/prepare.py`, `benchmarks/comparison/prepare_cpp.py` and `prepare_holdout.py`. Used by `benchmarks/inst`, `benchmarks/c4`, `benchmarks/footprint` and the fuzzer's corpus generator. |
| `x86/inputs-vector` | `target/inputs-vector` | The `sse`, `avx` and `evex` streams from `benchmarks/comparison/prepare_vector.py` (Clang 21). |
| `x86/inputs-legacy` | `target/inputs-legacy` | The 16- and 32-bit `address`, `arithmetic`, `branch` and `compiler` streams. Their instruction counts match `benchmarks/stages/verify.py`. `compiler16` and `compiler32` have no `.widths` file. |
| `x86/inputs-x87` | `target/inputs-x87` | The x87 streams `floating16`, `floating32` and `floating64`: `benchmarks/comparison/vector.c` compiled by Clang 21.1.8 for 16- and 32-bit i386 and, with `-mno-sse`, for x86-64. The `.o` files are the objects they were cut from, with those of `compiler16` and `compiler32`. They have no `.widths` file. `benchmarks/x86-legacy/run.py` writes them with the ten 16- and 32-bit streams, which are byte-identical to `x86/inputs-legacy` and are not repeated here (`benchmarks/inst/X87.md`, section Streams). Their SHA-256 digests are pinned in `benchmarks/zydis/streams.csv`. The packed-record benchmark reads them as a fourth folder. |
| `x86/xed-inventory` | `target/xed-inventory` | XED witness data: `inputs.tsv`, `forms.tsv`, `slots.tsv` and `witnesses.tsv` from the XED inventory tooling (XED v2026.11.29 built from source, chip `ALL`; see `backends/x86/XED-INVENTORY.md`). `inputs.tsv` drives the packed-record equality check in `benchmarks/inst`. |
| `x86/llvm/inventory.tsv` | `target/llvm/inventory.tsv` | The LLVM 21.1.0 x86 record inventory for all three modes, with XED listings, from `tools/llvm_x86_inventory.py` (SHA-256 `0b33a238…d9b5edff0`, as `backends/x86/LLVM-INVENTORY.md` records). `check_llvm_x86` reads it. |
| `x86/perf-baseline39` | `target/perf-baseline39` | The frozen Varcha source tree the x86 streams were built from, with its own `SHA256SUMS`. Keep it unchanged. |
| `a64/c5` | `target/a64-oracle/a64` | The C5 streams (`backend`, `isolated`, `mixed`, `simd`, `sve`, `sme` as `.bin`, the shuffled inventory groups as `inv-*.raw`), `manifest.csv`, and `inventory.txt` (the 46,379 A64 inventory inputs as `word canonical-word record`). Used by `benchmarks/arm/c5` and its oracle. |
| `a64/fuzz-corpus` | `target/fp71/corpus` | The A64 word files the fuzzer's corpus generator reads (`fuzz/campaign.sh`), with `.names` files. |

Not included, because they can be rebuilt:

* **A64 oracle baseline.** Build the `oracle` binary of `benchmarks/arm/c5` on `main` and run `oracle target/a64-oracle/a64 target/a64-oracle/a64/inventory.txt target/a64-oracle/base.bin`. On a tree with the E1 rename of `Profile::extensions_hi` to `extensions_1` (15 December 2026 onward) the result must have SHA-256 `81e58656ba14ead87603d8bfe7210c4a374f3e689f947c4b397b3a8ebbb62497` over 5,910,594 cases. Earlier trees give `3630bebc501d34e581c7dd4029dd972e0f5a900445dc0a38fe6bc0788eedb82b`: the rename changed the oracle's text only, not a decoded result. `tools/fullcheck.sh` on `main` picks the baseline by the tree.
* **LLVM 21 TableGen dump.** It is 146 MB and above GitHub's file limit. `backends/x86/LLVM-INVENTORY.md` gives the `git archive llvmorg-21.1.0` and `llvm-tblgen` commands; the JSON has SHA-256 `b9bff4ed…62be2c14a`.
* **XED, LLVM and the reference engines.** iced is `valeria-org/iced` at `eb021de2c`, fARM64 is `binsnake/fARM64`; both are path dependencies of the benchmark workspaces (`../iced`, `../fARM64` beside the checkout).
