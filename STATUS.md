# Release ledger

**Development preview, 14 December 2026.** Nothing is published. Release scope: AMD64 with 32-bit and 16-bit x86 modes, ARM64 (A64 only), and the shared architecture and API. Other targets are [disabled work in progress](WIP.md) and have no gates.

Status key: **Pass** means the gate holds on the current tree with linked evidence. **Partial** means substantial evidence exists but the gate is not yet met. **Open** means little or no qualifying evidence. Detailed evidence lives in the [x86](backends/x86/EVIDENCE.md), [A64](backends/arm/EVIDENCE.md) and [shared](coverage/EVIDENCE.md) evidence pages.

## AMD64

| Gate | Requirement | Status | Evidence | Gap |
|---|---|---|---|---|
| A1 | Every pinned XED form decodes correctly in 16/32/64-bit; iced fixtures match or are justified; Haruspex boundaries match | Partial | [XED inventory](backends/x86/XED-INVENTORY.md), [operand comparison](backends/x86/XED-INVENTORY.md#operand-level-comparison), [difference ledger](backends/x86/DIFFERENCES.psv), [iced options](benchmarks/comparison/OPTIONS.md), [decoder audit](backends/x86/OPINFO.md#decoder-audit), [Haruspex](coverage/x86-profiles.md#all-archived-boundaries) | All 24,277 mode/form pairs match and keep their witnessed form IDs. All 129,862 XED observations agree at operand level, 111,786 directly and 18,076 through 21 reviewed categories. The 60 iced field and 41 error-class differences are 7 reviewed categories. The ledger is enforced by tests and both clients. The Python XED inventory and Haruspex checks need a re-run with a rebuilt wheel on this tree. |
| A2 | Complete APX, AVX10.2, AMX, AVX-512 and the vendor and historical sets | Partial | [LLVM inventory](backends/x86/LLVM-INVENTORY.md), [APX census](backends/x86/APX-CENSUS.md), [AVX10](backends/x86/AVX10.md), [AMX](backends/x86/AMX.md), [early](backends/x86/EARLY.md) | Every LLVM 21.1.0 APX, AMX, AVX10.2 and AVX-512 record (1,914, 65, 2,320 and 12,327) decodes in long mode with operands equal to LLVM or reviewed, and XED agrees wherever it decodes. Eight promoted AMX-TRANSPOSE loads and four YMM SAE conversions were added. Open: legality models for 80186, 80286 and later additions on earlier processors, and KNC, PadLock, Cyrix and MPX lack a second complete inventory. |
| A3 | Register, memory, stack, flag and x87/MXCSR effects for every form, or a documented unknown; evidence-backed processor flags | Partial | [effects ledger](backends/x86/EFFECTS.md), [per-form ledger](backends/x86/EFFECTS.psv), [instruction info](backends/x86/INSTRUCTION-INFO.md), [usage](backends/x86/USAGE.md), [flags](backends/x86/FLAGS.md) | All 17,402 form IDs in the three modes have covered or explicitly unknown effects in six categories, checked by the ledger test. 15,966 are complete. 1,436 keep a documented unknown: 830 unclassified MXCSR families (FP8, saturating conversions, AVX-512ER), 118 historical and 99 PadLock forms, and system, VM, enclave and far transitions. 21,231 of 21,835 iced-decodable form representatives match `InstructionInfoFactory`, and the other 604 fall in 32 reviewed classes. XED agrees on MXCSR for 122,943 of 127,145 witnesses, and every RFLAGS, register, memory, MXCSR and x87 difference has a reviewed class. Interrupt and VM-entry RFLAGS, VEX gather destinations and count-zero SHLD/SHRD writes remain coarse. Replication on a second machine is waiting on the user. |
| A4 | Intel, MASM, NASM, GAS and fast formatters with iced-level options; listings reassemble | Partial | [options](backends/x86/FORMAT.md#options), [option reassembly](backends/x86/FORMAT.md#option-reassembly) | Every iced `FormatterOptions` field has a documented counterpart except the per-operand options callback. LLVM MC 21 and ML64 reassemble the option listings of 50,415 stream and 64,341 XED instructions exactly as the defaults do, apart from documented assembler limits. NASM and GNU as were not available, so NASM listings and the GNU-only spellings are unverified. |
| A5 | Exact and canonical encoding of every form; OpCodeInfo-style metadata | Partial | [encoder](backends/x86/ENCODER.md), [metadata](backends/x86/OPINFO.md) | Every form ID of ten dialect profiles (4,595, 4,594 and 8,221 in 16/32/64-bit) builds, encodes canonically and decodes back. `op_info` matches iced's OpCodeInfo on 12,369 of 13,176 pairs, with 804 reviewed and none open. 94,865 of 94,935 direct builds match. All 2,693 refusals have an asserted structural reason. C, C++17 and Python expose the metadata. APX and AVX10.2 metadata has no second reference, since iced predates both. |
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
| C1 | x86 decode with all operands readable at or below iced and yaxpeax on every stream | Open | [Packed record](benchmarks/inst/README.md#standing-after-the-second-round) through the `decode_inst_next` cursor: long mode 12.8–18.6 against iced 8.6–15.5, 16/32-bit 11.8–16.9 against 7.6–11.1, vector 18.2–30.8 against 12.5–14.2 | Long mode 1.16–1.48×, 16/32-bit 1.22–1.89× and vector 1.45–2.17× the faster engine. Map 0F vectors use constant descriptors. Maps 0F38/0F3A, VEX broadcasts and supplemental 0F forms still take the packed or general reader, since their rules are not `const fn`. Scalar accessors (`OpKind`, `Inst::op_register` and others) add 2.2–4.5 ns against 1.1–2.4 for iced. |
| C2 | Full editable x86 record at most 1.25× iced | Partial | [`x86::Inst`](benchmarks/inst/README.md#standing-after-the-second-round) through the cursor: 11.8–30.8 | Passes on backend (1.21×), holdout (1.16×) and branch32 (1.22×). branch16 1.28×, compiler16 1.29×, cpp 1.36×; the other streams 1.45–2.17×. The facade record stream is within 2.5 ns of the cursor. The shared 304-byte `Instruction` with eager effects takes 77–137. |
| C3 | Length scan at most 0.8× iced | Partial | [Summary](benchmarks/inst/README.md#standing-after-the-second-round) 9.0–21.9 | Passes on backend (0.78×) and held-out (0.73×). cpp 0.93×, sse 0.98×, mixed 1.04×, avx 1.16×, evex 1.55× and 16/32-bit 1.05–1.42×. |
| C4 | Formatting, encoding, relocation and instruction info at or below iced and Zydis | Open | [C4 benchmark](benchmarks/c4/README.md), [formatting](benchmarks/c4/README.md#formatting), [info](benchmarks/c4/README.md#instruction-information), [encoding and relocation](benchmarks/c4/README.md#encoding-and-relocation-14-december-2026) | Intel, MASM and NASM formatting are below iced on all four streams (0.79–0.96×) and GAS is within 1% on the large ones. Fast formatting is 2.5–2.8× iced. Encoding is 1.4–1.6× iced (36–51 ns) and relocation 1.2–1.7× (221–361 ns, about 95 ns of it decoding into the general record). Instruction info is 1.9–2.3× iced; streaming each 304-byte `Instruction` alone costs 11–14 ns. Zydis is not available on this host. |
| C5 | A64 decode and formatting at or below LLVM, Capstone and fARM64 on every stream | Partial | [C5 benchmark](benchmarks/arm/c5/README.md), [results](benchmarks/arm/c5/README.md#results-14-december-2026), [equality oracle](benchmarks/arm/c5/README.md#equality-oracle), [A64 native](benchmarks/arm/native/README.md) | Ten pinned streams, including Clang SVE2 and SME2 code and the inventory split into base, SIMD, SVE and SME. Printing is 0.41–0.70× LLVM on all ten. Compact decoding is 0.51–0.94× fARM64 on the four compiler streams, Clang SVE2 (17.2 ns, was 37.2) and the SME inventory. It is 1.13× on Clang SME2, 1.17× on the SIMD inventory, 1.36× on the SVE inventory (58.9 ns, was 150.6) and 1.58× on the base inventory, where 59% of words still build a full record. Capstone 5.0.9 prints at 700–1,004 ns and rejects SME2 forms. |
| C6 | C/C++ batch within 15% of Rust; C decode plus details at or below Zydis | Partial | [packed records](benchmarks/inst/README.md#c-interface) | `va_x86_decode` matches the Rust packed loop within measurement spread. C decode with header and operands takes 47.7–60.9 ns. Zydis took 51–58 on an earlier run. A same-host comparison needs the Zydis archives. |
| C7 | x86 record at most 48 bytes (aim 32–40), A64 at most 40 bytes | Partial | [x86 record](backends/x86/src/inst.rs), [A64 record](backends/arm/src/inst.rs) | The editable `x86::Inst` is 48 bytes and the owned `arm::Inst` 32 bytes. Stack and code size are not yet reported for every change. |

## Robustness, API and documentation

| Gate | Requirement | Status | Evidence | Gap |
|---|---|---|---|---|
| D1 | External differential fuzzer for both families with round trips, no panics, recorded CPU-hours | Partial | [fuzzer](fuzz/README.md), [campaign](fuzz/RESULTS.md) | The 2.40 CPU-hour campaign over 92.4 million inputs had no panics or API inconsistencies, and every other difference has a reviewed category. Three product findings remain open with reproducers: `66 0F 37` is accepted as GETSEC, the AT&T VCVTPH2BF8/VCVTPH2BF8S memory listings are ambiguous, and EVEX.b is accepted on register VCVTTBF162IBS/IUBS. LLVM MC 21 is the only assembler, and NASM, MASM and Fast listings are not reassembled. |
| D2 | Streaming at every split; malformed and truncated inputs | Pass | [fuzzer streams](fuzz/RESULTS.md#streaming-d2), [stream splits](coverage/PRESETS.md#streaming-at-every-split), [truncation](benchmarks/comparison/TRUNCATION.md) | |
| E1 | Frozen 0.1 Rust API without performance-limiting shapes; rustdoc and examples | Open | [API map](API.md), [contract](CONTRACT.md) | Packed x86 records and record streams are in place. Before the freeze, the API map lists the remaining changes: an owned A64 record, effects on request in the generic record, runtime record dispatch, complete rustdoc and a stability policy. |
| E2 | C, C++17 and Python parity with versioned, ABI-checked headers | Partial | [parity table](bindings/PARITY.md), [parity matrix](consumers/examples/parity.psv), [bindings](bindings/README.md) | Of 123 capability groups, 98 are bound in all three languages, 8 partly, 5 not at all and 12 stay Rust-only. x86 per-form metadata, A64 explicit addressing and the effects audit are bound. The ABI check covers 272 functions and 107 records. Owned A64 records are bound in all three languages. One-call relocation and the x86 operation classifiers are missing. |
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
