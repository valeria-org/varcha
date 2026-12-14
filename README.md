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
| `x86/xed-inventory` | `target/xed-inventory` | XED witness data: `inputs.tsv`, `forms.tsv`, `slots.tsv` and `witnesses.tsv` from the XED inventory tooling (XED v2026.11.29 built from source, chip `ALL`; see `backends/x86/XED-INVENTORY.md`). `inputs.tsv` drives the packed-record equality check in `benchmarks/inst`. |
| `x86/llvm/inventory.tsv` | `target/llvm/inventory.tsv` | The LLVM 21.1.0 x86 record inventory for all three modes, with XED listings, from `tools/llvm_x86_inventory.py` (SHA-256 `0b33a238…d9b5edff0`, as `backends/x86/LLVM-INVENTORY.md` records). `check_llvm_x86` reads it. |
| `x86/perf-baseline39` | `target/perf-baseline39` | The frozen Varcha source tree the x86 streams were built from, with its own `SHA256SUMS`. Keep it unchanged. |
| `a64/c5` | `target/a64-oracle/a64` | The C5 streams (`backend`, `isolated`, `mixed`, `simd`, `sve`, `sme` as `.bin`, the shuffled inventory groups as `inv-*.raw`), `manifest.csv`, and `inventory.txt` (the 46,379 A64 inventory inputs as `word canonical-word record`). Used by `benchmarks/arm/c5` and its oracle. |
| `a64/fuzz-corpus` | `target/fp71/corpus` | The A64 word files the fuzzer's corpus generator reads (`fuzz/campaign.sh`), with `.names` files. |

Not included, because they can be rebuilt:

* **A64 oracle baseline.** Run `oracle.exe target/a64-oracle/a64 target/a64-oracle/a64/inventory.txt target/a64-oracle/base.bin` from `benchmarks/arm/c5` on `main`. The result must have SHA-256 `3630bebc501d34e581c7dd4029dd972e0f5a900445dc0a38fe6bc0788eedb82b` over 5,910,594 cases.
* **LLVM 21 TableGen dump.** It is 146 MB and above GitHub's file limit. `backends/x86/LLVM-INVENTORY.md` gives the `git archive llvmorg-21.1.0` and `llvm-tblgen` commands; the JSON has SHA-256 `b9bff4ed…62be2c14a`.
* **XED, LLVM and the reference engines.** iced is `valeria-org/iced` at `eb021de2c`, fARM64 is `binsnake/fARM64`; both are path dependencies of the benchmark workspaces (`../iced`, `../fARM64` beside the checkout).
