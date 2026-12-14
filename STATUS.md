# Release ledger

**Development preview, 14 December 2026.** Nothing is published. Release scope: AMD64 with 32-bit and 16-bit x86 modes, ARM64 (A64 only), and the shared architecture and API. Other targets are [disabled work in progress](WIP.md) and have no gates.

Status key: **Pass** means the gate holds on the current tree with linked evidence. **Partial** means substantial evidence exists but the gate is not yet met. **Open** means little or no qualifying evidence. Detailed evidence lives in the [x86](backends/x86/EVIDENCE.md), [A64](backends/arm/EVIDENCE.md) and [shared](coverage/EVIDENCE.md) evidence pages.

## AMD64

| Gate | Requirement | Status | Evidence | Gap |
|---|---|---|---|---|
| A1 | Every pinned XED form decodes correctly in 16/32/64-bit; iced fixtures match or are justified; Haruspex boundaries match | Partial | [XED inventory](backends/x86/XED-INVENTORY.md), [iced options](benchmarks/comparison/OPTIONS.md), [Haruspex](coverage/x86-profiles.md#all-archived-boundaries) | All 24,277 mode/form pairs have a match, but operand-level agreement is checked only for register spellings (89,995 of 91,011). 60 iced field differences and 1,016 XED register differences need a reviewed justification list. |
| A2 | Complete APX, AVX10.2, AMX, AVX-512 and the vendor and historical sets | Partial | [APX census](backends/x86/APX-CENSUS.md), [AVX10](backends/x86/AVX10.md), [AMX](backends/x86/AMX.md), [early](backends/x86/EARLY.md) | Further APX, vector, system, legacy and vendor coverage and historical legality models are listed as open. |
| A3 | Register, memory, stack, flag and x87/MXCSR effects for every form, or a documented unknown; evidence-backed processor flags | Partial | [instruction info](backends/x86/INSTRUCTION-INFO.md), [usage](backends/x86/USAGE.md), [flags](backends/x86/FLAGS.md) | 12,148 of 12,467 iced rows match directly. Effects are not yet audited per form. Replication on a second machine is waiting on the user. |
| A4 | Intel, MASM, NASM, GAS and fast formatters with iced-level options; listings reassemble | Partial | [formatting](backends/x86/FORMAT.md) | Five styles exist and reassemble on the EVEX subset. Option parity with iced is unaudited. |
| A5 | Exact and canonical encoding of every form; OpCodeInfo-style metadata | Open | [encoder](backends/x86/ENCODER.md) | 94,865 of 94,935 direct builds match and 2,693 are refused. Per-form opcode/instruction strings, operand kinds, CPUID and modes are not exposed. |
| A6 | Typed assembler for every form, mnemonic selection, block encoding and relocation in all modes | Partial | [typed assembly](backends/x86/CODE-ASM.md), [selection](backends/x86/SCALAR-SELECT.md), [blocks](backends/x86/BLOCKS.md) | All 2,280 iced assembler methods are exercised. Coverage of every form and every relocation kind is unverified. |

## ARM64

| Gate | Requirement | Status | Evidence | Gap |
|---|---|---|---|---|
| B1 | Every pinned AARCHMRS A64 record decodes, formats, encodes and round-trips; Apple extensions | Partial | [inventory](backends/arm/INVENTORY.md), [typed audit](backends/arm/TYPED.md), [profiles](backends/arm/A64-PROFILES.md) | 46,193 of 46,379 inputs re-encode. 10 inputs are unsupported and 176 unavailable cases need justification. |
| B2 | Integer, SIMD, FP status, system, SVE and SME effects, or explicit unknown | Partial | [scalar effects](backends/arm/SCALAR64.md), [FP controls](backends/arm/FP-CONTROLS.md) | SIMD, system, SVE, SME and FP status effects are listed as open. |
| B3 | Name selection for every form; layout with ADRP pairs, literals, veneers, branch expansion and MOPS groups | Partial | [selection](backends/arm/TYPED.md#selecting-a-mnemonic), [page pairs](backends/arm/PAGE_PAIRS.md), [veneers](backends/arm/VENEERS.md) | 20,823 inputs rebuild by name and 25,277 need an explicit form. |

## Performance

Same host, matched runs, pinned and held-out streams. Current figures are from the [AMD64 stage run](benchmarks/stages/results/amd64/README.md) in ns per instruction on an i5-9600KF.

| Gate | Requirement | Status | Current | Gap |
|---|---|---|---|---|
| C1 | x86 decode with all operands readable at or below iced and yaxpeax on every stream | Open | [Packed record](benchmarks/inst/README.md#standing-after-this-work) through the `decode_inst_next` cursor: long mode 12.4–19.2 against iced 8.8–15.7, 16/32-bit 13.3–17.1 against 7.7–11.4, vector 29.9–59.0 against 12.8–14.0 | Long mode 1.14–1.41×, 16/32-bit 1.30–1.87× and vector 2.3–4.2× the faster engine. Vector recognition alone exceeds iced's whole decode. Reading operands as `Operand` values adds about 10 ns. |
| C2 | Full editable x86 record at most 1.25× iced | Open | 85–93 | About 6–8× iced. The shared `Instruction` is 304 bytes and computes effects eagerly. |
| C3 | Length scan at most 0.8× iced | Open | [Summary](benchmarks/inst/README.md#standing-after-this-work) 9.0–27.8 | Held-out passes at 0.73× and backend measured 0.80–0.82×. Mixed and C++ are 0.94–1.05×, 16/32-bit 1.05–1.66× and vector 1.15–1.98×. |
| C4 | Formatting, encoding, relocation and instruction info at or below iced and Zydis | Open | [Zydis comparison](benchmarks/zydis/README.md) | Not measured against the iced formatter, encoder, BlockEncoder or InstructionInfoFactory. |
| C5 | A64 decode and formatting at or below LLVM, Capstone and fARM64 on every stream | Partial | [A64 native](benchmarks/arm/native/README.md) | Compact 14.2 against fARM64 20.2. LLVM leads the SIMD stream. |
| C6 | C/C++ batch within 15% of Rust; C decode plus details at or below Zydis | Open | [SDK fields](benchmarks/comparison/sdk-fields/README.md) | C decode plus details 257–288 against Zydis 51–58. |
| C7 | x86 record at most 48 bytes (aim 32–40), A64 at most 40 bytes | Partial | [compact](benchmarks/comparison/COMPACT.md), [packed record](benchmarks/inst/README.md) | The packed editable `x86::Inst` holds every explicit operand in 48 bytes, above the 32–40 aim. The shared `Instruction` is 304 bytes. The A64 record is not measured here. |

## Robustness, API and documentation

| Gate | Requirement | Status | Evidence | Gap |
|---|---|---|---|---|
| D1 | External differential fuzzer for both families with round trips, no panics, recorded CPU-hours | Open | | No fuzzing harness exists. |
| D2 | Streaming at every split; malformed and truncated inputs | Partial | [stream splits](coverage/PRESETS.md#streaming-at-every-split), [truncation](benchmarks/comparison/TRUNCATION.md) | Needs a re-run on the current tree. |
| E1 | Frozen 0.1 Rust API without performance-limiting shapes; rustdoc and examples | Open | [contract](CONTRACT.md) | The shared record shape blocks C2. The API must be revised before it is frozen. |
| E2 | C, C++17 and Python parity with versioned, ABI-checked headers | Partial | [parity matrix](consumers/examples/parity.psv), [bindings](bindings/README.md) | Target-specific constructors, fixups and metadata are incomplete. |
| E3 | Clean SDKs and wheels for Windows x64 and Linux x86-64/AArch64; offline build; freestanding links | Partial | [validation record](coverage/EVIDENCE.md#validation-record) | Passed on the previous tree. Needs a re-run after each API change. |
| F1 | One-page ledger with detailed evidence in backend docs | Pass | This page | |

## Waiting on the user

- License and publication policy.
- A second machine for processor flag measurements.
- Any macOS target.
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
