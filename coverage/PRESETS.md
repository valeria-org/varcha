# Native preset identity

[The reviewed CSV](native-presets.csv) records a regression check for all 28 native named profiles (5 x86, 12 A64, 3 A32 and 8 T32). [The offline Rust test](../crates/disasm/tests/preset_identity.rs) verifies the exact target, mode, options and three extension words for each profile. The [external comparison](../tools/check_preset_identity.py) also checks the observed form identities on 886,649 input and profile combinations (224,375 x86 and 662,274 Arm). Every instruction is treated as data.

## Feature names and reserved positions

A saved feature setting needs its target, profile word and one-bit mask. Enumeration positions can change. The [SDK ledger](../consumers/examples/profile-bits.csv) fixes the public name at each position in `options`, `extensions`, `extensions_1` and `extensions_2`. A dash reserves the position. The bit number starts at zero. The same number in another column has a separate meaning.

| Target | Assigned | Reserved | Assigned but absent from every named ISA preset |
|---|---:|---:|---:|
| x86 | 207 | 49 | 42 |
| Arm | 134 | 122 | 91 |
| CIL | 2 | 254 | 1 |

The starting assignments come from ABI 5 discovery. This checks compatibility of the public mapping. Independent opcode examples below check the meaning of four names. The count outside presets excludes processor-specific profiles. Many names select dialects or disable functionality. A named bit can still require other features or a particular mode.

The [Rust check](../crates/disasm/tests/preset_identity.rs) verifies all 768 cells (12 feature columns across x86, Arm and CIL) and the preset counts. The [C and C++17 clients](../consumers/examples/parity.h) compare every advertised bit and use the C++ name lookups. The [Python tests](../bindings/python/tests/test_profile_identity.py) compare the four dictionaries and check that malformed discovery data is rejected. Setting any reserved bit on the target default must fail profile validation. Review a new assignment by updating its reserved cell, affected counts and independent controls together.

Two pairs of neighboring `extensions` bits have no named ISA preset coverage. The controls enable neither, each separately and both together.

- x86 bits 22 and 23 select `alt-mov-cr8` and `short-ud0`. The [iced CR8 case](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/DecoderTest64.txt#L6801) gives `F0 0F 20 C1` as MOV RCX, CR8 in the AMD dialect. The [ordinary UD0](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/DecoderTest64.txt#L19357) consumes `0F FF CE`. The [short UD0](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/DecoderTest64.txt#L32585) consumes only `0F FF`. Varcha exposes the two choices independently. By default the locked MOV remains inspectable and unavailable.
- A64 bits 3 and 4 select `sysreg128` and `sysinstr128`. LLVM MC 21.1.0 with `-triple=aarch64 -mattr=+d128 -show-encoding` assembled `mrrs x4, x5, ttbr0_el1` to `04 20 78 D5` and `sysp #2, c0, c4, #1, x0, x1` to `20 04 4A D5`. The assembler supplies the bytes and spellings. The Varcha test checks independent gates and unchanged form IDs under all four settings.

## How to read the counts

- `forms` counts distinct independent source names in that mode. `pairs` counts the source associations, including inputs corroborated under several names. `inputs` counts distinct byte strings. Rows for profiles in the same mode reuse the same inputs.
- `available` and `unavailable` count full-width results by the selected profile. `shorter` means the profile recognized a shorter first instruction. `error` means no instruction was returned. The last four columns of counts sum to `inputs`.
- `source_sha256` fingerprints the ordered independent input-to-form associations. `identity_sha256` covers the profile words and the result for each sorted byte string at IP zero. A success contributes its length, advance, opcode offset, code, mnemonic, flow, availability and modifiers. A failure contributes the status and required input count. The check compares both readers' common fields, cursor progress and errors, and requires exact replay of the consumed span.

These counts describe how this version behaves on independently sourced inputs. An available result may have a different identity from the reference dialect. Use the family evidence for instruction meaning, effective features, flags and legality. An unchanged count can conceal a changed opcode or a swapped availability decision, so both digests must match.

## Distinguishing form codes from mnemonics

Across the 28 native presets, the checker confirms zero multi-mnemonic `(code, modifiers)` collisions on all x86, A64 and A32 presets (with code `24803` selecting `jcxz`, `jecxz` or `jrcxz` by address size on x86). On `t32*` presets, only `(code=0, modifiers=0)` maps to `{'lsls', 'movs'}`, reflecting the Thumb-16 architectural alias `LSLS #0` / `MOVS`. Keep the profile, operands and modifiers with the code when storing an editable instruction. Retain the original bytes for exact replay.

On 20 December 2026 `native-presets.csv` was regenerated for the 11 promoted A32/T32 presets and to reflect the two previously reviewed `reserved-bf16-sae` x86 witnesses (`62f57f1868d3` `VCVTTBF162IBS` and `62f57f186ad3` `VCVTTBF162IUBS` with `EVEX.b`, moving `x86-16`, `x86-32` and `x86-64` by `-2` available / `+2` unavailable; all 12 A64 rows, `x86-16-early` and `x86-knc` stayed byte-identical). `x86-processors.csv` kept identical counts and `source_sha256` across all 27 rows, refreshing `identity_sha256` for locked 486 CMPXCHG (`ffc5131`) and REX2 PAUSE (`17f9d03`) form IDs.

## Inputs and known differences

The [XED inventory](../backends/x86/XED-INVENTORY.md) supplies 129,862 associations over 24,277 mode and IFORM pairs. Only the XED input, mode, IFORM, slot and chip columns are used. The checker applies each named preset without any per-instruction changes. Four ordinary-mode inputs end at `0F FF` with no ModRM byte, including one prefixed form. They are truncated under the general profiles. The separate short UD0 setting recognizes the two-byte opcode. The [early 16-bit](../backends/x86/EARLY.md) and [Knights Corner](../backends/x86/KNC.md) dialects can reinterpret or reject modern instructions. Their positive evidence comes from their dedicated tests.

The [Arm inventory](../backends/arm/INVENTORY.md) supplies 46,379 distinct A64 words from 4,349 records. LLVM 21 and 23 corroborate the spellings and encodings. All 12 A64 presets consume all four bytes with zero errors, retaining the ten [unassigned MSR immediate selectors](../backends/arm/A64-PROFILES.md#pstate-selectors) structurally as unavailable `system::UNALLOCATED_PSTATE` (since `4c47880`; earlier baselines reported them as `UNSUPPORTED`). The generic inventory omits Apple's vendor-specific operations. See [the compiler-profile checks](../backends/arm/A64-PROFILES.md#apple-m1-compiler-profile) and [the M1 Max evidence](../backends/arm/README.md#apple-a64-vendor-profile) for their separate scopes and inputs.

### XABORT flow correction

The [state transition checks](../backends/x86/tests/state_restore.rs) classify XABORT as conditional. It can fall through outside a transaction or transfer to a saved address. There is no branch target operand. This changes the identity hash for four x86 presets and 27 processor and mode pairs. The early 16-bit preset keeps its existing interpretation.

The ledger review compared 73 rows, including 66 where the instruction was unavailable. The two XED inputs `C6 F8 5A` and `C6 F8 A5` each account for 31 records. The additional 64-bit input `4F C6 F8 5A` accounts for 11. Replaying only those records with their old flow field restored all 32 earlier x86 fingerprints, including the unchanged early profile. Source hashes, feature words and counts were unchanged. The shipped check always requires the corrected results.

## Named processor profiles

[The processor ledger](x86-processors.csv) applies nine [x86 processor baselines](../backends/x86/PROCESSORS.md) to the same XED corpus in all three modes. It pins the vendor, flag selector and archive name separately from the decode masks. The identity digest includes all three. Two processors can have identical feature masks while using different flag evidence. [An offline Rust check](../crates/disasm/tests/processor_identity.rs) cross-checks the public mode-specific CPU profiles, C flag selector numbers and the source digests in both ledgers.

| Mode | Combinations | Available | Unavailable | Shorter | Truncated |
|---|---:|---:|---:|---:|---:|
| 16 | 263,799 | 126,472 | 137,318 | 0 | 9 |
| 32 | 311,337 | 163,225 | 148,103 | 0 | 9 |
| 64 | 590,220 | 284,307 | 305,719 | 176 | 18 |
| All | 1,165,356 | 574,004 | 591,140 | 176 | 36 |

Both Ryzen profiles apply the operand-size override to 88 near relative branches each in 64-bit mode. The check requires a 66h prefix and a two-byte reduction from an XED rel32 form. Each profile has 81 conditional branches, four calls and three jumps in this category. The truncated rows are the short UD0 examples described above. These totals describe the software profiles. They do not predict execution, host configuration or flag values.

## Streaming at every split

[The Rust comparison](../crates/disasm/tests/preset_streams.rs) takes only preset names and bytes from the detailed inventory. It tests each prefix, including empty and complete input, both as the final buffer and as a chunk that may grow. The starting address is four bytes before wraparound in the profile’s address space. The starting byte position is 37, independently of the address.

| Presets | Inputs | Split positions | Non-final requests for more bytes |
|---|---:|---:|---:|
| x86 | 224,375 | 1,654,318 | 1,182,667 |
| Arm (A64, A32, T32) | 662,274 | 3,297,338 | 2,635,064 |
| All | 886,649 | 4,951,656 | 3,817,731 |

The check compares full, compact and summary visitors, including exact errors, uncommitted cursors on failure, instruction lengths, wrapped addresses and outgoing state. It compares compact projections with the expanded record and reopens detached snapshots. A non-final success must match the complete input. A complete shorter prefix can legitimately decode differently once it is declared final. These checks cover consistency and retry behavior. The inventory digests above separately pin the complete input results.

For the processor rows, the Rust comparison reuses the ordinary x86 preset inputs once per processor. Both the installed Python audit and the Rust test check profile-specific counts. The additional 8,554,185 split positions include 7,388,513 requests for more bytes.

The Windows validator runs this comparison with both feature sets when given either inventory. To run it independently, save the detailed input with `--details` below and set `VARCHA_PRESET_INPUTS` to its absolute path. Supply all presets of either or both supported families.

```sh
cargo test --frozen --release -p varcha --no-default-features --features targets --test preset_streams -- --include-ignored --nocapture
cargo test --frozen --release -p varcha --no-default-features --features all --test preset_streams -- --include-ignored --nocapture
```

## Reproduce and review changes

Install the matching wheel and run with one or both independent sources. The Arm check requires LLVM MC 21.1.0 on PATH and a directory with LLVM 23.1.5 tools. The Windows SDK validator runs the applicable comparisons when supplied with its XED inventory or combined Arm references.

```sh
python -I -B tools/check_preset_identity.py --xed-witnesses /path/to/xed-inventory/witnesses.tsv
python -I -B tools/check_preset_identity.py --processors --xed-witnesses /path/to/xed-inventory/witnesses.tsv
python -I -B tools/check_preset_identity.py --aarchmrs /path/to/Instructions.json --llvm23-bin /path/to/llvm23/bin
```

Use the ISA preset details as input to the Rust checks. The processor comparison reads the general x86 rows from that file. Pass `--details FILE.csv` on each revision to compare individual rows. `--report NEW.csv` saves a candidate aggregate report. Both require a new path. Investigate every difference before updating the checked-in ledger. The checker never changes the reviewed baseline. A source change, profile change and decode change each warrant separate review.
