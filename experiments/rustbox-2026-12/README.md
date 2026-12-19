# Working files of the rustbox rounds, December 2026

This branch is an archive and is not meant to be merged. It holds the working files that the rustbox sessions of 14–15 December 2026 kept outside the repository: round notes, measurement scripts, summaries and the source of variants that were tried and rejected. They are kept so that a later round can read what was tried instead of redoing it.

Each round's results, its rejected designs among them, are in the documents on `main`; this archive does not replace them. Binaries, build trees, profiles and raw timing outputs over 300 KB are not included.

The files are kept as they were. Paths point to the rustbox layout (`/home/claude/projects/varcha-ws/…` and a session scratchpad under `/tmp`), and scripts assume that host. The scripts on `main` that replaced them take their paths from arguments: [tools/VERIFY.md](../../tools/VERIFY.md), `tools/fullcheck.sh` and `benchmarks/gates/`.

| Folder | Work | Results on `main` |
|---|---|---|
| `c1` | Sixth x86 decode round (C1) | `benchmarks/inst/README.md`, sixth round |
| `c1r7`, `c1r8`, `c1r9`, `c1r10` | Seventh to tenth decode rounds, including the length scan (C3) in the eighth; `edit*.py` and `*.diff` are the variants | `benchmarks/inst/README.md`, the rounds' sections and their "Tried and rejected" tables |
| `x87` | Five x87 rounds: 16/32-bit x87 heads, `floating64`, the x87 escapes in the plain cache, a lead 66 at the vector exit, the out-of-line reader (`NOTES.md`; `gen.py` and `*.patch` are the variants) | `benchmarks/inst/X87.md` |
| `c1prefix` | Eleventh round: lead-66 heads in the record cursor's head, which closed C1 (`NOTES.md`; `gen.py`, `index-e3*.rs` and `e3e.diff` are the variants) | `benchmarks/inst/README.md`, eleventh round |
| `c1confirm` | The C1 check on `main` at `8abf4e5` | `benchmarks/inst/README.md`, "On main at `8abf4e5`" |
| `c4`, `c4s`, `c4verify` | C4 rounds four to six (formatting, encoding, relocation, storage) and their equality checks | `benchmarks/c4/README.md` |
| `c5p` | C5 printing round | `benchmarks/arm/c5/README.md` |
| `gates` | C4, C5 and C6 measured again on current `main`, with Zydis and Capstone (`NOTES.md`) | the benchmarks' "rustbox, current main" sections |
| `bench` | The pinned runner and the baseline rotations | `benchmarks/gates/run.sh` |
| `a1llvm` | A1 with the LLVM MC trees (`NOTES.md`) | `backends/x86/XED-INVENTORY.md` |
| `a3`, `a3checkers`, `flags` | A3 effects: MXCSR, the checkers, the SHLD/SHRD zero-count correction, and test-only flag probes | `STATUS.md` A3, `backends/x86` effects pages |
| `a4n` | A4 NASM round | `STATUS.md` A4 |
| `a5` | A5 second-reference round | `STATUS.md` A5 |
| `b2b3` | Second B2 and B3 round (A64) | `STATUS.md` B2, B3 |
| `e1`, `e2`, `forka`, `forkb`, `spec_*.py` | E1 renames, rustdoc completion and ABI 6; E2 parity | `API.md`, `bindings/PARITY.md` |
| `frozen` | Re-validation of the frozen 0.1 tree | `STATUS.md` validation |
| `scripts`, `tools`, top-level `*.py` and `*.sh` | Helpers: line endings, document edits, classifiers, the earlier `fullcheck.sh` and `eolcheck.sh` | |
| `download-list.md` | The download list prepared for the user (A1 approved and fetched; the rest withdrawn or not approved) | `STATUS.md`, Waiting on the user |
