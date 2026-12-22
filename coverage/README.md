# Coverage ledgers

The [processor guide](x86-profiles.md) records decode baselines and the offline Haruspex comparison. The [x86 flag evidence](../backends/x86/FLAGS.md) separates defined ISA results from published observations. The [Apple guide](../backends/arm/README.md#apple-a64-vendor-profile) records the source of each A64 extension group.

The [native preset ledger](native-presets.csv) pins identity, lengths and availability across all 28 native named profiles (5 x86, 12 A64, 3 A32 and 8 T32). The [reproduction instructions](PRESETS.md) describe the independent input selection and how to review individual changes.

The [language parity matrix](../consumers/examples/parity.psv) is a separate regression baseline under ABI 10. Its 890 selected examples cover all 100 active presets (5 x86, 23 Arm, 17 MIPS, 8 Power, 11 EVM, 6 Lua, 5 CPython, 11 Wasm, 10 CIL and 4 RISC-V). At IP 4096, each row records the input and canonical bytes, form ID, advance, flow, availability, modifiers, operand values, effects and default text. A dash in the canonical column means that encoding must fail with a profile error and `context` indicates that reconstruction requires external state. Both errors must leave output untouched. All four clients check that semantic spans cover the text. Operands use the numeric kinds from [varcha.h](../bindings/c/include/varcha.h). The nine effect fields are flag reads, flag writes, clears, sets, undefined flags, operand reads, operand writes, stack pops and stack pushes. A stack count of -1 indicates unknown. Values captured from this preview let the four clients detect changes across releases. This matrix provides no independent evidence of ISA correctness.

Run the [Rust check](../crates/disasm/tests/parity.rs) with `cargo test --frozen -p varcha --features all --test parity`. The Windows package check uses the same rows for the installed [C and C++ clients](../consumers/examples/) and the installed [Python package](../bindings/python/tests/test_parity.py). The [batch comparison](../tools/check_batches.py) exercises streaming, short buffers and partial prefixes across both named and default profiles.

Add `--iced-fields /path/to/iced/src/UnitTests/Intel/Decoder` to the batch comparison or Windows SDK build for the physical field check. It compares all 30,061 default-option positive inputs with explicit constant offsets in the six [pinned files](../benchmarks/comparison/OPTIONS.md).

All 10 target ledgers (`1..=10`) are active under ABI 10 with zero dormant backends (`coverage/arm.psv`: 275 rows, `coverage/x86.psv`: 246, `coverage/wasm.psv`: 61, `coverage/mips.psv`: 55, `coverage/cpython.psv`: 37, `coverage/lua.psv`: 34, `coverage/power.psv`: 32, `coverage/cil.psv`: 31, `coverage/evm.psv`: 7, `coverage/riscv.psv`: 5; **783** active rows checked by `coverage.py`).

These are provisional, independently maintained test scopes. Each pipe-delimited file describes one backend. The Rust engine never reads these files. Each row describes a revision, profile, family and form or a bounded set of test inputs. Some rows overlap. The full form counts for the native ISAs are still unknown. A family missing from this directory is unexamined.

Run `python tools/coverage.py` to check all 10 active backend ledgers and print the verified dimensions per row. Use `--backend x86` to focus on one backend or `--json` to retain all statuses and evidence paths. The checker validates the schema, source paths, row identity, scoped denominators and coverage of the release targets. It does not derive test results from implementation tables or upgrade a status when a test passes.

| Code | Interpretation |
|---|---|
| `?` | Unexamined or unknown denominator |
| `G` | Documented gap |
| `I` | Implemented at least in part, with remaining verification or implementation gaps |
| `V` | Independently verified for all units under the stated scope only |
| `D` | Disputed, requiring an explicit evidence decision |
| `-` | Inapplicable with rationale in the scope column |

For each row, a V counts all its units only for the given column. Other statuses carry no claim of complete independent verification. Tests of a sample count only the sampled inputs. A reserved space can verify rejection without increasing the number of implemented operations. `defined` concerns membership in the named enumeration, `decode` the stated fields and boundaries, and `effects` the specific observable effects compared. `observations` is separate from architectural effects and requires evidence for each CPU. The remaining columns cover printing, encoding, typed assembly, relocation, language parity and portability.

Evidence paths start at the corresponding backend directory. Backend guides record the fixture revisions, command lines and remaining gaps. See the [comparison script](../tools/references.py) for external checks.

Before adding a verified column, specify exactly what is being compared, how negative cases and skipped cases are counted, the independent tool or source revision and how to repeat the check. Supplement the ledger with a regression test when resolving any disagreement. Review older rows when feature gates, field meanings, aliases or profile revisions change.
