# Base SVE feature conditions and SME

A core that implements SME can provide many SVE and SVE2 operations in streaming mode. For example, `WHILEGE` accepts either SVE2 or SME, while `WHILELT` accepts either SVE or SME. Both operate on a single predicate here. The paired-predicate forms have different requirements. Use `sve::info` to inspect `feature` and `extensions` for the first route and `streaming_feature` and `streaming_extensions` for the alternative. The `available` bit describes a profile's feature support. Run-time streaming state, vector length, execution controls and FA64 are separate questions.

The correction covers 304 instruction records. The old SME profile rejected 3,511 valid sample words across integer arithmetic and shifts, permutations and copies, comparisons and predicate operations. Feature selection remains local to each form. In particular, SME alone does not enable ADR with vector addresses, FTSSEL, FFR operations, MATCH or HISTSEG. COMPACT keeps its separate SME2.2 condition.

## Independent comparison

Use the external [AARCHMRS 2026-03_rel build 751 file](INVENTORY.md) with `llvm-mc` 21.1.0 and Python on PATH. Set `VARCHA_AARCHMRS` to the path to `Instructions.json` and run the test from the workspace root.

```sh
cargo test --frozen -p varcha-arm --all-features --test sve_sharing -- --include-ignored
```

The [fixture reader](tests/sve_inventory/sharing.py) walks the A64 `sve` subtree. It accepts a direct feature condition for SVE or SVE2 with an optional SME alternative. It also evaluates the `size != 00` and `Rm != 11111` field restrictions attached to these conditions. It applies the [twelve fixed operand patterns](tests/movprfx/oracle.py) to the Arm bit diagrams. A witness requires LLVM `+all` to decode that word and report the instruction name or one of its listed aliases. The test pins the source and witness digests.

| Arm condition | Records | Distinct words |
|---|---:|---:|
| SVE or SME | 549 | 6,072 |
| SVE2 or SME | 254 | 2,629 |
| SVE alone | 178 | 2,109 |
| SVE2 alone | 23 | 262 |
| Total | 1,004 | 11,072 |

LLVM independently accepts 0 words with the generic A64 feature set, 8,181 with SVE, 11,072 with SVE2 and 8,701 with each of SME and SME2. Every other case must give an invalid-encoding diagnostic on the corresponding line. The [Rust test](tests/sve_sharing.rs) checks the same 55,360 decisions, including primary and alternative masks. All profiles must retain the instruction name, operands and effects. The effects comparison checks consistency between profiles and does not establish architectural effects independently.

For the 36,655 enabled cases, checked encoding must reproduce the input. Typed assembly from the decoded operation and operands must encode to LLVM's reassembled bytes. The fixture reader assembles each MOVPRFX independently to avoid constraining the next sample. Twelve logical immediates have redundant rotation bits in the original word. LLVM and Varcha both clear the redundant high rotation bit on assembly. For the other 18,705 cases, assembly and encoding must return `Error::Profile`. Setting `available = true` on a disabled instruction must still fail without writing output.

The sample excludes more complex feature expressions, including optional products and later extension revisions. It does not enumerate every operand, test every spelling or check execution on hardware.

## Streaming FEXPA

The [AARCHMRS](INVENTORY.md) record `fexpa_z_z_` has a separate condition, `FEAT_SVE || FEAT_SSVE_FEXPA`. Select SVE or SVE2 for the ordinary operation. For the streaming route, select SME2 and `ext::SSVE_FEXPA` in `Profile::extensions`. This explicit option uses bit 62 and is named `ssve-fexpa`. Neither SME2 nor a later SME revision automatically enables FEXPA in Varcha. FTSSEL remains SVE-only.

`sve::Element::H.fexpa()`, `S.fexpa()` and `D.fexpa()` take no operand values until `sve::assemble`. Supply the destination and source Z registers in that order. The C and C++ helper uses `VA_SVE_FEXPA`. Python exposes `ArmSveKind.FEXPA.form(bits)`. All three APIs accept 16, 32 or 64 bits. An eight-bit element returns an operand error.

The [LLVM comparison](tests/sve_inventory.rs) covers all four sizes and 32 × 32 register combinations. It compares nine LLVM configurations against Varcha. Base, SME, SME2, SME2.2 and `+ssve-fexpa,-sme2` reject all words. SVE, SVE2, `+sme2,+ssve-fexpa` and `+ssve-fexpa,-sme2p1` accept exactly 3,072 words each. The two positive streaming selections exercise the same Varcha profile and establish that SME2.1 is unnecessary.

```sh
cargo test --frozen -p varcha-arm --all-features --test sve --test sve_inventory -- --include-ignored fexpa
```

Among 36,864 observations, the 9,216 byte-element cases have an unassigned size. The 15,360 inactive cases retain their form and reject checked emission. For all 12,288 enabled cases, the test compares text and assembled bytes against LLVM MC 21.1.0, including reconstruction through the typed API. The expected register masks come directly from Zn and Zd. No numeric approximation or hardware result is checked.
