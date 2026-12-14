# x86 prefix comparison

[check_prefixes.rs](src/bin/check_prefixes.rs) compares the compact and expanded Rust readers against [the pinned iced fork](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33). It uses the public Rust APIs in the comparison workspace. No input bytes are executed.

```sh
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_prefixes
```

The same run is available through `tools/references.py --iced-prefixes`. The existing `map38-check` feature enables the needed iced register metadata and Varcha form-width queries.

For each mode, 19 prefix sequences include no prefix, segment and address overrides, individual and paired F2/F3, 66 in either order with F2/F3, and LOCK combinations. The driver tries four opcode maps with all 256 opcode values, followed by every possible next byte and a fixed nonzero tail. The second pass uses iced AMD mode with every eighth following byte. Its Varcha profile enables AMD branch widths, short UD0 and alternate CR8 encoding.

| Mode | Inputs | iced positive | Near branch targets | Memory addresses |
|---|---:|---:|---:|---:|
| 16 | 5,603,328 | 1,924,277 | 172,840 | 754,200 |
| 32 | 5,603,328 | 1,924,304 | 172,840 | 754,200 |
| 64 | 5,603,328 | 1,812,505 | 179,336 | 752,595 |
| Total | 16,809,984 | 5,661,086 | 525,016 | 2,260,995 |

For each iced-positive input the compact reader checks instruction extent and physical displacement and immediate spans. It expands the instruction to compare mnemonic and availability, near branch targets across wrapping addresses, and explicit memory base, index, active scale and displacement or IP-relative target at the selected address width. This counts buffers. Multiple buffers can have identical leading instructions. The test makes no assertion about inputs iced rejects. Independent [XED selector checks](../../backends/x86/SIMD0F.md#redundant-operand-size-prefix) cover positive and negative inputs.

## Pinned distinctions

* 14,670 PUSHF and POPF rows use the base mnemonic in Varcha. The test requires the corresponding 32- or 64-bit operand width.
* 834 [vendor instructions](../../backends/x86/VENDOR.md) use different names. Each accepted spelling is tied to a specific iced code.
* 3,264 register forms of 0F 0D decode as a prefetch with an invalid operand. Another 1,215 memory forms of 0F 18 decode as PREFETCHRST2. The pinned iced fork names these slots reserved NOPs. The driver checks the ordinary profile's availability and operand diagnostics and separately requires the reserved NOP with identical physical fields under `FORCE_RESERVED_NOP`.

## Archived comparison

For archived Varcha trees predating these changes use `--scalar-repeat --redundant-selectors` with [compare_revision.py](compare_revision.py) and the [16/32-bit runner](../x86-legacy/README.md). Leave both switches off for comparisons between revisions with matching prefix coverage.

The all-features and minimal builds each compared 25,667,216 cases with the pre-compact archive. The wide matrix includes 292,864 additional checks on combined 66 and F2/F3 prefixes, HRESET, REX2 and LOCK. The [same-length controls](prefix_controls.rs) applied on 1,849 fixture and random checks and 1,598,726 matrix checks. All four compiler streams compared directly. The separate legacy runs used controls in 255,996 of 1,179,648 prefix checks and 507,373 of 4,535,376 audit checks. Both switches apply exclusively to selected archived `Unsupported` results. The archived decoder must reproduce the result with equivalent prefixes, including every field, transformed byte identity, truncation status and profile restriction.
