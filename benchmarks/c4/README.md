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
