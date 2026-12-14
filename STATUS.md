# Release ledger

**Development preview, 14 December 2026.** Nothing is published. Release scope: AMD64 with 32-bit and 16-bit x86 modes, ARM64 (A64 only), and the shared architecture and API. Other targets are [disabled work in progress](WIP.md) and have no gates.

Status key: **Pass** means the gate holds on the current tree with linked evidence. **Partial** means substantial evidence exists but the gate is not yet met. **Open** means little or no qualifying evidence. Detailed evidence lives in the [x86](backends/x86/EVIDENCE.md), [A64](backends/arm/EVIDENCE.md) and [shared](coverage/EVIDENCE.md) evidence pages.

## AMD64

| Gate | Requirement | Status | Evidence | Gap |
|---|---|---|---|---|
| A1 | Every pinned XED form decodes correctly in 16/32/64-bit; iced fixtures match or are justified; Haruspex boundaries match | Partial | [XED inventory](backends/x86/XED-INVENTORY.md), [iced options](benchmarks/comparison/OPTIONS.md), [Haruspex](coverage/x86-profiles.md#all-archived-boundaries) | All 24,277 mode/form pairs have a match, but operand-level agreement is checked only for register spellings (89,995 of 91,011). 60 iced field differences and 1,016 XED register differences need a reviewed justification list. |
| A2 | Complete APX, AVX10.2, AMX, AVX-512 and the vendor and historical sets | Partial | [APX census](backends/x86/APX-CENSUS.md), [AVX10](backends/x86/AVX10.md), [AMX](backends/x86/AMX.md), [early](backends/x86/EARLY.md) | Further APX, vector, system, legacy and vendor coverage and historical legality models are listed as open. |
| A3 | Register, memory, stack, flag and x87/MXCSR effects for every form, or a documented unknown; evidence-backed processor flags | Partial | [effects ledger](backends/x86/EFFECTS.md), [per-form ledger](backends/x86/EFFECTS.psv), [instruction info](backends/x86/INSTRUCTION-INFO.md), [usage](backends/x86/USAGE.md), [flags](backends/x86/FLAGS.md) | All 17,402 form IDs in the three modes have covered or explicitly unknown effects in six categories, checked by the ledger test. 15,966 are complete. 1,436 keep a documented unknown: 830 unclassified MXCSR families (FP8, saturating conversions, AVX-512ER), 118 historical and 99 PadLock forms, and system, VM, enclave and far transitions. 21,231 of 21,835 iced-decodable form representatives match `InstructionInfoFactory`, and the other 604 fall in 32 reviewed classes. XED agrees on MXCSR for 122,943 of 127,145 witnesses, and every RFLAGS, register, memory, MXCSR and x87 difference has a reviewed class. Interrupt and VM-entry RFLAGS, VEX gather destinations and count-zero SHLD/SHRD writes remain coarse. Replication on a second machine is waiting on the user. |
| A4 | Intel, MASM, NASM, GAS and fast formatters with iced-level options; listings reassemble | Partial | [formatting](backends/x86/FORMAT.md) | Five styles exist and reassemble on the EVEX subset. Option parity with iced is unaudited. |
| A5 | Exact and canonical encoding of every form; OpCodeInfo-style metadata | Partial | [encoder](backends/x86/ENCODER.md), [metadata](backends/x86/OPINFO.md) | Every form ID of ten dialect profiles (4,595, 4,594 and 8,213 in 16/32/64-bit) builds, encodes canonically and decodes back. `op_info` matches iced's OpCodeInfo on 12,317 of 13,176 pairs, with 856 reviewed and none open. 94,865 of 94,935 direct builds match. All 2,693 refusals have an asserted structural reason. The facade and C/C++/Python bindings do not yet expose `op_info`, and APX and AVX10.2 metadata has no second reference. |
| A6 | Typed assembler for every form, mnemonic selection, block encoding and relocation in all modes | Partial | [typed assembly](backends/x86/CODE-ASM.md), [selection](backends/x86/SCALAR-SELECT.md), [blocks](backends/x86/BLOCKS.md) | All 2,280 iced assembler methods are exercised. Coverage of every form and every relocation kind is unverified. |

## ARM64

| Gate | Requirement | Status | Evidence | Gap |
|---|---|---|---|---|
| B1 | Every pinned AARCHMRS A64 record decodes, formats, encodes and round-trips; Apple extensions | Pass | [inventory](backends/arm/INVENTORY.md#reviewed-unavailable-inputs), [unavailable ledger](backends/arm/UNAVAILABLE.psv), [typed audit](backends/arm/TYPED.md), [profiles](backends/arm/A64-PROFILES.md), [gate evidence](backends/arm/EVIDENCE.md#release-gate-b1-14-december-2026) | All 4,349 records have a re-encoding witness. All 46,379 inputs decode: 46,193 re-encode and 186 are justified as constrained (176) or UNDEFINED (10). Apple groups confirmed on nine profiles. The SDK checker's pinned digest in `tools/check_aarchmrs.py` and the LLVM 23 runs need a repeat. |
| B2 | Integer, SIMD, FP status, system, SVE and SME effects, or explicit unknown | Partial | [effects ledger](backends/arm/EFFECTS.md), [per-form ledger](backends/arm/EFFECTS.psv), [gate evidence](backends/arm/EVIDENCE.md#release-gate-b2-14-december-2026) | All 7,648 form IDs have covered or explicitly unknown effects in six categories, checked by an exhaustive sweep, LLVM TableGen and 109,872 QEMU SVE runs. 7,264 are complete. 384 keep one documented unknown: 266 Streaming SVE legality cases, 90 BF16 or FLOGB FP status, 16 exception, 8 AMX, 3 SYS and 1 HINT. |
| B3 | Name selection for every form; layout with ADRP pairs, literals, veneers, branch expansion and MOPS groups | Partial | [selection](backends/arm/TYPED.md#selecting-a-mnemonic), [explicit addressing](backends/arm/TYPED.md#explicit-addressing), [page pairs](backends/arm/PAGE_PAIRS.md), [veneers](backends/arm/VENEERS.md) | 22,931 inputs rebuild by name, including every fixed-width input, and 93 ambiguous requests return `Context`. 23,169 SVE and SME inputs need an explicit form because names do not carry element arrangements. Bindings lack `select_with`. |

## Performance

Same host, matched runs, pinned and held-out streams. Current figures are from the [AMD64 stage run](benchmarks/stages/results/amd64/README.md) in ns per instruction on an i5-9600KF.

| Gate | Requirement | Status | Current | Gap |
|---|---|---|---|---|
| C1 | x86 decode with all operands readable at or below iced and yaxpeax on every stream | Open | Compact record without operands 11.5–19.0 against iced 10.9–16.8 | Operand access is not in the measured loop. Vector and 16/32-bit streams trail iced. |
| C2 | Full editable x86 record at most 1.25× iced | Open | 85–93 | About 6–8× iced. The shared `Instruction` is 304 bytes and computes effects eagerly. |
| C3 | Length scan at most 0.8× iced | Open | Summary 10.8–16.2 | About 1.0× iced. |
| C4 | Formatting, encoding, relocation and instruction info at or below iced and Zydis | Open | [Zydis comparison](benchmarks/zydis/README.md). [Info](benchmarks/c4/README.md#instruction-information) 47–61 against iced 24–27 | Not measured against the iced formatter, encoder or BlockEncoder. Info is 1.9–2.3× iced after direct dispatch of the common forms (was 122–141). Streaming each 304-byte `Instruction` alone costs 11–14 ns. |
| C5 | A64 decode and formatting at or below LLVM, Capstone and fARM64 on every stream | Partial | [A64 native](benchmarks/arm/native/README.md) | Compact 14.2 against fARM64 20.2. LLVM leads the SIMD stream. |
| C6 | C/C++ batch within 15% of Rust; C decode plus details at or below Zydis | Partial | [packed records](benchmarks/inst/README.md#c-interface) | `va_x86_decode` matches the Rust packed loop within measurement spread. C decode with header and operands takes 47.7–60.9 ns. Zydis took 51–58 on an earlier run. A same-host comparison needs the Zydis archives. |
| C7 | x86 record at most 48 bytes (aim 32–40), A64 at most 40 bytes | Partial | [packed record](backends/x86/src/inst.rs), [compact](benchmarks/comparison/COMPACT.md) | The editable `x86::Inst` is 48 bytes and the A64 compact view 40 bytes. Stack and code size are not yet reported for every change. |

## Robustness, API and documentation

| Gate | Requirement | Status | Evidence | Gap |
|---|---|---|---|---|
| D1 | External differential fuzzer for both families with round trips, no panics, recorded CPU-hours | Open | | No fuzzing harness exists. |
| D2 | Streaming at every split; malformed and truncated inputs | Partial | [stream splits](coverage/PRESETS.md#streaming-at-every-split), [truncation](benchmarks/comparison/TRUNCATION.md) | Needs a re-run on the current tree. |
| E1 | Frozen 0.1 Rust API without performance-limiting shapes; rustdoc and examples | Open | [API map](API.md), [contract](CONTRACT.md) | Packed x86 records and record streams are in place. Before the freeze, the API map lists the remaining changes: an owned A64 record, effects on request in the generic record, runtime record dispatch, complete rustdoc and a stability policy. |
| E2 | C, C++17 and Python parity with versioned, ABI-checked headers | Partial | [parity matrix](consumers/examples/parity.psv), [bindings](bindings/README.md) | Packed x86 records are available in all three languages. The ABI check covers 238 functions and 99 records. Target-specific constructors, fixups and metadata are incomplete, and A64 has no packed record yet. |
| E3 | Clean SDKs and wheels for Windows x64 and Linux x86-64/AArch64; offline build; freestanding links | Partial | [validation record](coverage/EVIDENCE.md#validation-record) | Passed on the previous tree. Needs a re-run after each API change. |
| F1 | One-page ledger with detailed evidence in backend docs | Pass | This page | |

## Waiting on the user

- License and publication policy.
- A second machine for processor flag measurements.
- Any macOS target.
- The pinned Zydis 4.1.1 and Zycore-C 1.5.2 source archives (downloads) for same-host Zydis comparisons in C4 and C6.
- Installing the `x86_64-unknown-none` Rust target (a download). Until then the x86-64 freestanding link cannot run. The installed `x86_64-unknown-linux-gnu` core library needs libc memory functions and unwinding, so it is no substitute.

## Validation baseline

`tools/verify.py` runs formatting, documentation, clippy, all-feature, no-default and isolated-backend tests, feature isolation and freestanding links. See [the validation record](coverage/EVIDENCE.md#validation-record) for earlier full results.

Baseline on 14 December 2026 at commit `7b5f80e` (Windows x64, rustc 1.100.1, `python -I -B tools/verify.py --target aarch64-unknown-none --target x86_64-unknown-none`, 9 minutes):

| Check | Result |
|---|---|
| Graph | 6 workspace packages, zero registry or Git packages, release graph limited to x86 and AArch64 |
| fmt, rustdoc with warnings denied, clippy with warnings denied | Pass |
| All features | 1,000 tests passed, 0 failed |
| No default features | 575 passed, 0 failed |
| Isolated backends | 44 passed, 0 failed, feature isolation checks pass |
| AArch64 freestanding link | Pass, 1,378,256 bytes |
| x86-64 freestanding link | Not run, target not installed |
