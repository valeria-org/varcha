# x86 decoder fixture results

The comparison admits all **79,770** [pinned fixture rows](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder). Varcha decoded all 76,027 expected instructions and consumed the fixture bytes. Of the 3,743 expected errors, 3,702 matched the strict error classification. No row returned `Unsupported`. No option group was skipped.

| Mode | Positive rows | Matched fields | Rounding differences | MPX differences | Negative rows | Strict matches | Error class differences | Zhaoxin SM2 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 16-bit | 19,614 | 19,598 | 16 | 0 | 697 | 689 | 5 | 3 |
| 32-bit | 19,615 | 19,599 | 16 | 0 | 698 | 691 | 5 | 2 |
| 64-bit | 36,798 | 36,770 | 16 | 12 | 2,348 | 2,322 | 23 | 3 |
| **Total** | **76,027** | **75,967** | **48** | **12** | **3,743** | **3,702** | **33** | **8** |

The [decoder example](../../backends/x86/examples/check_decoder.rs) compares decoded fields after spelling normalization, including selected operands, prefixes and field offsets. The [remaining inventory](src/bin/remaining.rs) checks structural acceptance, consumed length, availability and strict negative results. The [option inventory](OPTIONS.md) records the profiles and fixture hashes. These counts apply to the pinned examples and say nothing about the frequency of instructions in deployed programs.

## Differences from the fork

* In [48 integer-to-double conversions](../../backends/x86/README.md#why-48-integer-to-double-conversions-differ-from-iced), Varcha ignores inactive rounding-control fields that iced reports. The four mnemonics are VCVTDQ2PD, VCVTUDQ2PD, VCVTSI2SD and VCVTUSI2SD.
* In 12 relaxed [MPX](../../backends/x86/MPX.md) examples the fork masks the reserved REX extension of a BND register number. Varcha preserves the encoded index and reports the operand as invalid.
* In 33 rows the fork expects `NoMoreBytes`, while Varcha returns `Invalid` in strict mode. Thirteen incomplete MOV encodings cannot fit into 15 bytes. The others have enough bytes to identify a disallowed form in the selected profile. These include 12 [historical x87 selectors](../../backends/x86/X87-HISTORICAL.md), six [0F 04 and 0F 0A selectors](../../backends/x86/HISTORICAL.md), and two disabled LAHF/SAHF instructions. The other 34 of the fork's 67 `NoMoreBytes` rows return `Truncated`.
* Eight rows use `F2 0F A6 C0` or `F3 F2 0F A6 C0`. The fork expects an invalid instruction. The enabled [Zhaoxin SM2](../../backends/x86/VENDOR.md) profile recognizes the assignment in both structural and strict modes. The count includes repetitions with different options.

## Structural decoding

Availability and decode success are separate. Of the 76,027 positive rows, 73,307 are available and 2,720 are structural records under `NoInvalidCheck`. The latter include the 12 MPX differences. The decoder example reports 2,712 relaxed matches, of which 2,708 are unavailable. The four available cases are TR3 transfers with `MovTr`.

On the negative side the default decoder recovered 3,642 records, excluding the eight SM2 cases. This includes 681 in 16-bit mode, 683 in 32-bit mode and 2,278 in 64-bit mode. Of those records, 381 have an invalid LOCK prefix. The strict comparison reruns every negative input with `STRICT_ENCODING`. The two views cover the same inputs and their counts must not be added. Structural decoding now includes 124 further Cyrix records, three withdrawn PCOMMIT examples and 20 long-mode records with a missing mandatory prefix. Among the 93 inputs still without a record, 34 are truncated and 51 cannot fit the 15-byte limit. Eight legacy `0F B8` inputs have competing layouts. [IA-64 JMPE](https://www.laputan.org/pub/books/ADAG.pdf#page=118) takes an immediate and [POPCNT](https://www.felixcloutier.com/x86/popcnt) takes ModRM. A legacy input without a selecting prefix returns `Unsupported` when the dialect cannot be established.

## Reproduce

After [comparison setup](../README.md#reproduce), run from the Varcha root. These tools parse fixtures without executing the instructions.

```sh
python benchmarks/comparison/options.py
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --bin remaining
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --bin remaining -- --rows > target/remaining.tsv
cargo run -q --frozen -p varcha-x86 --all-features --example check_decoder -- ../iced/src/UnitTests/Intel/Decoder | python benchmarks/comparison/options.py --checker -
```

`remaining` prints totals to standard error. Its optional TSV contains one row per unsupported positive example, so the current output is just the header. Each entry would include the source file and line, [opcode metadata](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Encoder/OpCodeInfos.txt) and combined [feature requirements](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/InstructionInfo). The default output groups any such gaps by map, family and feature set. Each table counts each missing row once.

Earlier inventories used smaller option sets. Their remaining counts included 11,063 unsupported positives after the first APX pass, 6,648 after hint, locking and scalar expansion, and 1,106 before the [system](../../backends/x86/SYSTEM.md), [fixed selector](../../backends/x86/FIXED01.md), [state](../../backends/x86/STATE.md), legacy 0F and [AMX](../../backends/x86/AMX.md) additions. The current run includes alternate interpretations that those snapshots excluded.
