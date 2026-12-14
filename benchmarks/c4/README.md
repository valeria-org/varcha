# Gate C4 comparisons with iced

This standalone crate times formatting, encoding, instruction information and block relocation for Varcha and iced on the same pre-decoded compiler streams. Before timing, both engines must decode the same instruction boundaries. iced lives only in this workspace.

```powershell
cargo build --offline --release --manifest-path benchmarks/c4/Cargo.toml
cmd /c start "" /b /wait /high /affinity 0x20 target\c4-bench\release\varcha-c4.exe target\inputs 5 200000
```

Prepare `target\inputs` as described in [the packed-record benchmark](../inst/README.md). The arguments are the input folder, rounds and the minimum instructions per sample. The output gives the median ns per instruction for each engine and their ratio.

| Operation | Varcha | iced |
|---|---|---|
| `format-*` | `x86::format` into a reused `String` | The matching formatter into a reused `String` |
| `encode` | `x86::encode` at the original IP | `Encoder::encode` at the original IP, reusing the buffer |
| `info` | `x86::analyze` plus a full `x86::usage` visit | `InstructionInfoFactory::info`, both use lists, and the read and written flags |
| `relocate` | `relocate` of the whole stream to IP + 16 MiB, caller storage preallocated | `BlockEncoder::encode` of the whole stream to the same address |

The two engines report different information. Varcha's usage also covers implicit stack and segment uses, and its effects keep conditional and undefined flags apart. Treat these figures as costs of the respective public APIs.

## Instruction information

`c4-info` runs the `info` row alone with the same streams, rounds and medians. `--parts` adds `analyze` and `usage` on their own and `touch`, a loop that reads only the code, modifiers and operand count of each record. `--stream NAME` selects one stream.

```powershell
cmd /c start "" /b /wait /high /affinity 0x20 target\c4-bench\release\c4-info.exe target\inputs 5 200000
```

Pinned runs on the i5-9600KF, 14 December 2026, ns per instruction:

| Stream | Varcha before | Varcha after | iced | Ratio after |
|---|---:|---:|---:|---:|
| mixed | 122.2 | 46.5 | 23.9 | 1.94 |
| backend | 137.4 | 59.3 | 26.3 | 2.26 |
| cpp | 140.7 | 61.0 | 26.5 | 2.30 |
| holdout | 140.2 | 57.6 | 27.0 | 2.14 |

The change dispatches the common integer and legacy SSE move forms directly in `analyze` and `usage` (see [USAGE.md](../../backends/x86/USAGE.md#cost)). Results are unchanged: the [effects digest](../../backends/x86/examples/effects_digest.rs) matched the previous build on all 15,957,076 records. On the backend stream `touch` alone takes 11–14 ns, because each 304-byte `Instruction` is streamed from memory, against iced's 40-byte record. `analyze` takes about 31 ns and `usage` about 52 ns when run alone. Only 1.5% of the instructions in the three large streams still take the general rules.
