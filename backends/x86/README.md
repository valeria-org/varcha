# x86 backend

This is a working subset of 16-, 32- and 64-bit x86. The scalar, x87 and vector families share a checked encoding path. The decoder uses borrowed input, fixed-size records and no heap. All instruction rules are explicit Rust source, with no generated tables. Typed constructors live in [construct.rs](src/construct.rs), [simd38.rs](src/simd38.rs), [simd3a.rs](src/simd3a.rs) and [x87.rs](src/x87.rs).

## Try it

With the x86 backend and encoding enabled, construct an APX ADD that leaves the flags unchanged.

```rust
use varcha_x86::{Alu, DEFAULT, NF, NDD, Register, alu, decode_fields, encode};

fn main() -> varcha_core::Result<()> {
    let dst = Register::gpr(18, 64)?;
    let add = alu(DEFAULT, Alu::Add, Some(dst), Register::RAX.into(),
                  Register::RBX.into(), true)?;
    let mut buffer = [0; 15];
    let n = encode(&add, 0x1000, &mut buffer)?;
    assert_eq!(&buffer[..n], &[0x62, 0xf4, 0xec, 0x14, 1, 0xd8]);
    let (decoded, fields) = decode_fields(DEFAULT, &buffer[..n], 0x1000, true)?;
    assert_eq!(decoded.modifiers & (NDD | NF), NDD | NF);
    assert_eq!(decoded.effects.reads, 0b110);
    assert_eq!(decoded.effects.writes, 0b001);
    assert_eq!(decoded.effects.written, 0);
    assert_eq!(fields.modrm, Some(5));
    Ok(())
}
```

## Compact decoding

On 64-bit hosts `CompactInstruction` occupies 48 bytes and borrows both
the source bytes and a `CompactDecoder`. Keep the decoder alive as long
as the views. The decoder owns one validated profile for the stream.
No allocation or optional feature is required.

```rust
use varcha_x86::{CompactDecoder, DEFAULT};

let decoder = CompactDecoder::new(DEFAULT).unwrap();
let bytes = [0x48, 0x83, 0x3d, 0xf9, 0xff, 0xff, 0xff, 0x80];
let view = decoder.decode(&bytes, 0x1000, true).unwrap();
assert_eq!(view.mnemonic(), "cmp");
assert_eq!(view.len(), 8);
assert_eq!(decoder.summary(&bytes, 0x1000, true).unwrap(), view.summary(0));
let (editable, fields) = view.expand_fields();
assert_eq!(fields.immediate.unwrap().offset, 7);
assert_eq!(view.operands(), editable.operands);
```

`summary_at` carries a caller-supplied byte position. `summary` starts at
position zero. Both report the form ID, IP, length, advance, flow and
availability. `decode` retains the input, prefix diagnostics and opcode
position. Use `operands` for a padded five-slot array or `expand_fields`
for all editable fields and flag effects in one pass. Expansion is
deliberately uncached. Keep the expanded value when inspecting it
repeatedly. For a stream of only summaries, `varcha::visit_summaries`
uses the same decoder and commits each accepted boundary.

The [common path](src/read/compact/index.rs) uses a read-only cache of
widths, control flow and operand layouts computed by Rust from the
[explicit recipes](src/forms/plain.rs). It handles common 64-bit
integer forms with a single optional operand-size prefix and REX, and
selected packed SSE forms. [Legacy modes](src/read/compact/legacy.rs) use
the same cache with different operand and address widths. They retain
the single-byte INC and DEC meanings of 40h through 4Fh. Historical
prefix dialects stay with the general reader. See the [16-bit and 32-bit
comparison](../../benchmarks/x86-legacy/README.md). Long mode also handles
common repeated-66 and CS-padded wide NOPs in the compact reader.
A [vector path](src/read/compact/packed.rs) shares prefix, operand form and
feature decisions for selected legacy SSE, VEX and EVEX forms on map 0F.
The [measurements](../../benchmarks/comparison/VECTOR.md) separate compact
reads from summaries and report code size and profile-specific timings.
The [operand comparison](../../benchmarks/comparison/PACKED.md) measures
reuse of register extensions, the source selector and the opcode offset.
These forms use the same address reader as full decoding.
It looks up address length by ModRM and checks
the SIB base where that changes the displacement. A partial input reports
the first incomplete field. A separate path applies the same recipes to
common LOCK forms, including forbidden uses. Strict prefix errors that
depend on the order of validation go through the general reader.
The [measurements](../../benchmarks/stages/results/amd64/README.md)
include malformed and partial input. The remaining readers still build
an expanded temporary for operand-dependent validation. Views that require
this fallback replay the exact source on demand for operands, mnemonic or
fields. Compact views defer flag effects until expansion. Profile and prefix exceptions,
invalid LOCK and incomplete fields retain the general reader's semantics.
The [record tests](tests/compact.rs) cover these contracts.

## Scalar selection

The `asm` feature enables [mnemonic selection](src/select.rs). Use `select(profile, mnemonic, operands, modifiers)` to choose a form from registers, typed memory, immediates or absolute targets. `Mnemonic::named` accepts the [791 canonical selector names](SCALAR-SELECT.md) from `mnemonics()` case-insensitively and [condition, vendor and mnemonic aliases](CODE-ASM.md). The [facade assembler](../../crates/disasm/src/x86_asm.rs) also accepts tuples, scoped labels and caller-owned statement slots. For SIMD, [`select_vector`](VECTOR-SELECT.md) chooses a legal encoding across 3,614 forms under 1,344 names. Specify the width for ambiguous operands. Dedicated vector and x87 builders remain available.

The [Knights Corner guide](KNC.md) describes the `x86-knc` preset, typed form selectors and operand transforms. [MPX](MPX.md) is a separate profile extension for BND0–3 and their instruction encodings. The [historical](HISTORICAL.md) and [Cyrix](CYRIX.md) guides list the map switches that resolve opcode collisions. For example, `0F 38` can start a three-byte opcode or be a complete two-byte SMINT in the Cyrix SMM dialect.

### Structural decoding and profile choices

The [structural tests](tests/structural.rs) cover cases where the fields determine one instruction shape despite a reserved combination. The decoder returns the original bytes with `available == false`. Check `diagnostics` for the covered fault rules. The safe facade can replay those bytes exactly. The checked encoder refuses them. Set `STRICT_ENCODING` for callers that require an immediate error on covered encoding violations.

The [LOCK comparison](XED-INVENTORY.md#adding-lock) checks prefix handling against Intel XED, including the 15-byte limit. [Fixed 0F 01 selectors](FIXED01.md) retain their mode diagnostic even when a forbidden LOCK is present.

`INVALID_ENCODING` in `Instruction::modifiers` marks a recovered field violation. Examples include scalar EVEX LL=3 without embedded rounding, zeroing a memory destination, destructive FP16 complex aliases, missing tile or vector index SIB bytes, out-of-bank tile registers, and 66 on PTWRITE. A missing SIB preserves the actual encoded address. No synthetic vector index is inserted. Packed LL=3 with ambiguous width still fails. Other diagnoses, including forbidden LOCK and disabled processor features, have their own classifications. Use `available` for the general check.

| `extensions_1` bit | Discovered name | Meaning |
|---:|---|---|
| 47 | `force-reserved-nop` | Interpret 0F 0D and 0F 18–1F as reserved two-operand NOPs before selecting assigned aliases, including MPX. |
| 48 | `no-pause` | Keep F3 90 as a repeated NOP and F3 41 90 as an extended XCHG. |
| 49 | `no-wbnoinvd` | Interpret F3 0F 09 as WBINVD while retaining F3. |
| 50 | `no-lahf-sahf64` | Disable LAHF and SAHF in long mode only. |
| 51 | `amd-segment-load` | Limit the offset to 32 bits for LSS, LFS and LGS with REX.W. |


The selector checks the literal at destination width before testing shorter signed fields. For example, `0xffff_ffff` can use ADD's sign-extended byte field at 32 bits. At 64 bits this positive literal cannot be represented by ADD's sign-extended 32-bit field. Use `Modifiers::FULL_IMMEDIATE` to avoid shortening, `NEAR` to select a wider direct branch, `LOCK` for supported memory operations, `XACQUIRE` or `XRELEASE` for hardware lock elision hints, `NF` to suppress flag updates or `ZU` for upper-bit zeroing on SETcc and immediate IMUL. `Modifiers::default_flags` takes the RFLAGS bits for CCMP and CTEST. Unsupported combinations fail before adding a statement.

Unplaced PC-relative memory operands show their absolute destination as `[rel address]` or `rel(address)` in AT&T output. These are display annotations until the instruction has an address. After encoding, decode the bytes at the chosen IP to print the actual displacement.

The [selector tests](tests/selection.rs) cover each canonical name. Run `cargo test --frozen -p varcha-x86 --all-features --test selection -- --include-ignored --nocapture` with LLVM MC 21.1 on PATH to compare 4,796 cases. They cover register width, immediate boundaries, shifts, IMUL and three-operand NF encodings across 16-, 32- and 64-bit modes.

### Execution context

`diagnostics(i, cpl)` uses the instruction and optional privilege level.
`diagnostics_with(i, cpl, state)` accepts additional `PrivilegeState` facts
from the caller. Unknown values stay unknown. Neither function queries
the host. The [XED comparison](XED-INVENTORY.md#privilege-metadata) tracks
the distinction between nominal and conditional requirements.

* For [MONITOR](https://www.felixcloutier.com/x86/monitor) and
  [MWAIT](https://www.felixcloutier.com/x86/mwait), set `monitor_user` to
  `Some(false)` to model a ring-zero restriction. A nonzero CPL then
  yields #UD. See also [AMD MonMwaitUserEn](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=457).
* For [VMCALL](https://www.felixcloutier.com/x86/vmcall), native VMX root
  operation at nonzero CPL yields #GP(0). Outside VMX operation or in
  compatibility mode in VMX root operation the covered rule yields #UD.
  Non-root execution can cause a VM exit, outside this fault model.
* For [RSM](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1877),
  `in_smm = Some(false)` yields #UD. Inside SMM a nonzero CPL yields
  #GP(0) if `IA32_CORE_CAPABILITIES.RSM_IN_CPL0_ONLY` is set. Supply
  `rsm_cpl0_only` separately from `in_smm`.

C callers pass a `va_x86_privilege_state` to `va_x86_diagnose_with`.
A zeroed structure means all facts are unknown. C++17 has an overload of
`instruction::x86_diagnostics`. The [Python examples](../../bindings/python/tests/test_privilege.py)
use keyword arguments on `x86_diagnostics`.

## Current coverage

| Area | Implemented | Boundary |
|---|---|---|
| Profiles | Modes 16, 32, 64. `DEFAULT` selects 64 and `ALL_FEATURES`. Bits 0 through 9 select APX, BMI1, LZCNT, POPCNT, AVX, AVX2, AVX512F, AVX512VL, AVX512BW and AVX512DQ. AVX2 implies AVX. Bits 10 through 12 exclude x87, SSE3 and CMOV respectively. | This is an instruction decoder profile. It does not evaluate execution prerequisites such as OS vector state. SSE/SSE2 are assumed. |
| Scalar | Register, memory and immediate arithmetic, logical operations, single and double shifts, rotates, BMI1 and BMI2, MOV including absolute offsets, extension moves, LEA, tests, exchange, bit operations, multiply and divide, string I/O and memory operations, segment transfers, ENTER, BOUND, decimal adjustment, selected stack and system instructions, ENDBR. | See [forms.rs](src/forms.rs) for exact opcode groups. Some encodings return `Unsupported`, including many F2/F3 forms. |
| Addressing | 16-bit base/index pairs, 32/64-bit ModRM/SIB, segment overrides, address-size override, displacement spans, RIP/EIP-relative data. | `Memory.target` holds the absolute PC-relative target. On edits it takes precedence over the original displacement. Memory widths are in bits. Register ID zero denotes an absent component. |
| Branches | All 16 conditions for short/near Jcc, SETcc and CMOVcc. JMP, JMPABS, CALL, RET, loop and count-register branches. | Low-level `encode` emits one form and returns `Range` for an unreachable target. `promote` widens short Jcc/JMP once. The [facade layout driver](../../crates/disasm/src/layout/branch.rs) can expand counted transfers on x86-64 with `BranchPolicy::Direct`. `BranchPolicy::Indirect` also permits inline address literals for counted transfers, JMP, CALL and Jcc. |
| APX | REX2, R16–R31 addressing on covered legacy and EVEX instructions, JMPABS, promoted arithmetic and BMI operations, CMOVcc/CFCMOVcc, SETZUcc, CMPccXADD, KMOV, paired stack operations, balanced push/pop hints, CCMP and CTEST. D5 still decodes AAD outside long mode. | [apx.rs](src/apx.rs) covers the promoted scalar forms. Exhaustive reserved-field validation remains open. |
| System | [Registers, selectors and descriptors](SYSTEM.md), [fixed 0F 01 selectors](FIXED01.md), [cache and state instructions](STATE.md), [explicit MSR transfers](MSR.md), VMX memory forms and explicit traps. | Privilege requirements and selected fault diagnostics are separate from CPU support. |
| Intel AMX | [38 VEX and seven promoted tile forms](AMX.md), including 17 withdrawn encodings. | The tile configuration is runtime state. Data dimensions and row strides are not inferred from a tile ID. |
| x87 | WAIT and the D8–DF escape opcodes, including register arithmetic, integer, floating-point and BCD memory formats, comparisons, conditional moves, transcendental functions and saved state. | [x87.rs](src/x87.rs) covers explicit operands, RFLAGS and stack movement. [Historical forms](X87-HISTORICAL.md) include FRSTPM, FNSTDW and FNSTSG. Floating-point exceptions, status and tag simulation remain open. |
| SIMD | Selected legacy SSE/SSE2 and 128/256-bit VEX packed moves, arithmetic, logic, saturation, shifts, shuffles, comparisons, unpacking and conversions. Selected scalar float moves, arithmetic and comparisons, VZEROUPPER, VZEROALL, [MMX](MMX.md) and [VEX mask operations](../../benchmarks/comparison/MAP38.md#vex-0f-mask-instructions). | [vector.rs](src/vector.rs) lists the supported map-0F combinations. The [SIMD 0F inventory](SIMD0F.md) adds typed immediate shifts, conversion and partial-move forms, SSE4a, MXCSR and fences. |
| AMD, VIA and Zhaoxin | [XOP](XOP.md) maps 8, 9 and A, TBM, LWP, [3DNow!, PadLock and GMI](VENDOR.md). | The vendor guide records selector aliases, feature masks and processor-specific implicit accesses. |
| 0F38 | VEX BMI, SSSE3, SSE4.1/4.2, AVX, AVX2, FMA3, AVX2 gathers, integer dot products, AES, GFNI, SHA, SM3/4, [Key Locker](src/keylocker.rs), RAO-INT, half-to-single conversion and the pinned AVX-512 families. | [map38.rs](src/map38.rs) shares forms across legacy, VEX and EVEX. [map2.rs](src/map2.rs) handles indexed memory and additional EVEX families. |
| 0F3A | Legacy, VEX and EVEX forms in the pinned corpus, including MMX PALIGNR, string compares, immediate vector operations, FMA4, XOP VPERMIL2, RORX and HRESET. | [map3a.rs](src/map3a.rs) handles 382 form IDs. See the separate MMX and XOP guides for the adjacent maps. MVEX remains open. |
| AVX-512 | Every standard EVEX form in the pinned decoder cases on maps 0F, 0F38, 0F3A, 5 and 6. Register extension, masking, zeroing, element broadcast, embedded rounding, SAE, compressed displacements and VSIB. | [evex.rs](src/evex.rs) defines common decorators. The separate APX tests exercise extended vector addressing. |
| Format | Lowercase Intel-style text by default, compact hexadecimal Fast listings, GAS, NASM and MASM. `render` supports semantic tokens and address resolution. | [Text and assembly checks](FORMAT.md) document aliases, width annotations and assembler discrepancies. |
| Register and memory use | [`usage`](USAGE.md) visits explicit and implicit locations and reports a nominal stack change. | Check uncertainty bits for partial or unavailable records. |

Some feature bits change the decoded operation. Without BMI1 or LZCNT the corresponding F3-prefixed scan instructions resolve to BSF or BSR. Recognized but unavailable instructions such as an APX ADD without APX set `available = false` and encoding returns `Profile`. A partial field that can fit within 15 bytes returns `NeedMore` before finality and `Truncated` at end of input. A known field extending past byte 15 returns `Invalid` immediately. No error advances the caller's state.

## String instructions

Use `select` with the width-specific mnemonic (for example `Mnemonic::named("cmpsq")`), no explicit operands, and optional `Modifiers::REP`, `REPNE` and `ADDRESS_OVERRIDE`. The [string builder and decoder](src/strings.rs) retain the implied memory, accumulator and port operands. `string_info` identifies the source segment, SI and DI registers, count register and address size for INS, OUTS, MOVS, CMPS, STOS, LODS and SCAS. In long mode an ignored legacy selector does not cancel an earlier FS or GS override. Destination string storage uses ES.

`StringInfo::step(rflags)` gives the signed byte step for each active index. `iterations(count)` masks the count to the address width and returns inclusive lower and upper bounds. For [repeated comparisons](https://www.felixcloutier.com/x86/rep:repe:repz:repne:repnz) a nonzero count allows an early exit after one iteration. Zero iterations preserve the incoming flags. [CMPS](https://www.felixcloutier.com/x86/cmps:cmpsb:cmpsw:cmpsd:cmpsq) and SCAS otherwise report the effects of the last comparison. The normal effect masks describe one active iteration. F2 on a non-comparison is retained as `UnspecifiedF2` and its bounds are unknown. See the [repetition, segment and address tests](tests/strings.rs).

## Legacy selections and branches

`Register::segment(index)` accepts indices 0 through 5 for ES, CS, SS, DS, FS or GS. `mov` uses the GPR's width for register forms. A [memory transfer](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/xed-isa.txt#L6804-L6853) always uses a 16-bit selector, including with REX.W. The default decoder preserves MOV to CS and reserved fields 6 and 7 with an invalid-operand diagnostic. In 64-bit mode the older ES, CS, SS and DS stack opcodes are unavailable. `push` and `pop` use the mode's default width, and `segment_stack` accepts an explicit stack operand width. The [early 16-bit dialects](EARLY.md) can assign 0F to POP CS, allow MOV CS and select duplicate conditional jumps, returns and immediate MOV forms. By default 0F starts an opcode escape. Descriptor state, interrupt inhibition and the number of bytes overwritten by a [32-bit segment push](https://cdrdv2-public.intel.com/835781/325462-sdm-vol-1-2abcd-3abcd-4.pdf#page=1746) are outside the explicit operand masks.

`Fields::immediate2` identifies the second physical field of ENTER, independently of its allocation size. [Primary opcode tests](tests/primary.rs) cover decimal adjustments, PUSHA/POPA, INT1, INTO, IRET, RETF, port I/O, XLATB and BOUND. BOUND uses a pair of memory bounds in legacy modes. The ModRM pattern distinguishes it from EVEX before vector decoding. [Intel XED](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/xed-isa.txt#L6868-L6878) also identifies PAUSE with an ignored REX prefix. Its pattern has no REX2 restriction, and the pinned v2026.11.29 kit reads PAUSE for every REX2 payload. The [APX specification](https://cdrdv2-public.intel.com/784266/355828-intel-apx-spec.pdf#page=19) reserves REX2 on map 0 rows 4, 7, A and E, the prefixes, 0F, 62, C4, C5 and D5 and on map 1 rows 3 and 8 and 0F (`reserved_rex2` in [apx.rs](src/apx.rs)). Opcode 90 is not among them, and neither these rows nor the other REX2 restrictions cited in this repository, such as [the state-area #UD rule](STATE.md#forbidden-rex2-on-state-areas), mention F3 90 or PAUSE. XED is the reference here. `F3 D5 xx 90` decodes as PAUSE with the REX2 form ID 0x106390, the PAUSE ID with the REX2 bit, as `D5 00 90` distinguishes NOP. The payload is ignored, the form requires APX_F and checked encoding emits `F3 D5 00 90`. Under `NO_PAUSE`, B3 and B4 select the XCHG register as with REX, so `F3 D5 10 90` is `rep xchg r16d, eax`. The F6/F7 TEST /1 aliases retain distinct form IDs.

[Redundant repeat prefixes](tests/ignored_rep.rs) on ordinary scalar forms such as MOV, INC, CMP, BT and near transfers use `HINT_F2` or `HINT_F3`, including in strict mode. These bits alone do not indicate repetition, HLE or MPX. Use `string_info`, `hle` and `has_bnd_prefix` to check their roles. Canonical encoding emits the effective prefix once. To preserve duplicate prefixes and their order, replay the original decoded bytes. Mandatory selectors, P5 loop behavior, early opcode aliases and CPU-dependent PAUSE and bit-scan selection retain their own rules.

Use `has_bnd_prefix` to inspect the F2 prefix on supported transfers and `Modifiers::BND` to request it. This records the [MPX prefix](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=581) without simulating bounds registers. The [AMD branch rules](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24594.pdf#page=50) use option bit 63, `AMD_BRANCHES`. Both named Zen profiles include it. In 64-bit mode a 66h override can select a 16-bit near branch or return and truncate the target of a short branch or loop. REX.W cancels the override. `Modifiers::BRANCH16`, `BRANCH32` and `BRANCH64` select the [control transfer width](SCALAR-SELECT.md#branch-and-address-controls). [Branch tests](tests/branch_prefixes.rs) and [layout tests](../../crates/disasm/tests/extensions.rs) check target wrap, widening and rejected expansions.

[Block relocation](BLOCKS.md) covers branch shortening and promotion, counted transfers in all three modes, 64-bit indirect expansions, [scalar PC-relative address selection](BLOCKS.md#scalar-memory) and comparisons against 137 iced test declarations. The [encoder comparison](ENCODER.md) tracks all 4,936 iced code labels and separately measures byte choices, explicit operand corrections and checked refusals.

## Far transfers and transactions

`FarPointer::new16` and `new32` build the selector and offset for `far_call` or `far_jmp`. The selector occupies the bits directly above the offset in one immediate. `far_pointer` recovers both fields. `Fields.immediate` spans the offset, `immediate2` spans the selector. Layout copies these absolute fields. It rebases a RIP-relative memory operand naming a pointer table. This avoids treating the offset as a linear destination without descriptor state. The selector aliases `lcall` and `ljmp` choose far forms of CALL and JMP. `far_indirect` accepts 32-, 48- or 80-bit pointer storage where the profile permits it. See [Intel CALL](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=821), [AMD CALL](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=172) and the [mode tests](tests/far.rs). In long mode the AMD option suppresses the 64-bit offset selection on FF /3 and /5. See [CS dependencies and nominal frames](USAGE.md#far-transfer-selectors) for far transfers and returns.

[`cpuid::requirements`](src/cpuid.rs) reports direct feature tests for [APX](APX-CENSUS.md#cpuid-requirements), [scalar extensions and 3DNow!](CPUID-SCALAR.md), [legacy and vendor-specific forms](CPUID-LEGACY.md) and [vectors, masks and tiles](CPUID-VECTOR.md). This works even for a disabled form. The outer iterator in `alternatives()` lists paths. All tests on a chosen path must hold. Use `evaluate` to query a saved CPUID snapshot. It returns `None` when missing input could change the result. The library never samples the host.

```rust
use varcha_x86::{DEFAULT, cpuid, decode_fields};
use cpuid::CpuidRegister::{Ebx, Edx};

let (i, _) = decode_fields(DEFAULT, &[0x62, 0xf1, 0x7d, 8, 0x90, 0xcc], 0, true).unwrap();
let gates = cpuid::requirements(&i).unwrap();
let matched = gates.evaluate(|leaf, subleaf, reg| match (leaf, subleaf, reg) {
    (7, 1, Edx) => Some((1 << 21) | (1 << 19)), // APX_F and AVX10 enabled
    (7, 0, Ebx) => Some(0),                    // no AVX512DQ
    (0x24, 0, Ebx) => Some(2),                 // AVX10 version 2
    _ => None,
});
assert_eq!(matched, Some(true));
```

Use `cpuid::requirements_for(&i, cpu.vendor)` to apply the selected vendor’s prefetch rules. [AMD APM volume 3](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24594.pdf#page=116) accepts any of ECX bit 8, EDX bit 29 or EDX bit 31 on extended leaf 80000001h for PREFETCH and PREFETCHW. The [Intel PREFETCHW table](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1701) uses ECX bit 8. Long mode alone therefore gives different answers. Select `AMD_PREFETCH` in the decode profile for the AMD /2 through /7 aliases. Asking for AMD enumeration on an already decoded PREFETCHWT1 returns `None` and preserves its identity. See the [mode and vendor tests](tests/cpuid_vendor.rs).

APX KMOV accepts either the AVX-512 feature for the requested width or AVX10.1. On Varcha profiles the `AVX10` extension bit represents at least version 1. This covers the converged AVX-512 families and VEX mask operations. To isolate the earlier AVX-512 feature bits, remove `AVX10` from `extensions_1` as well. Inherited execution conditions are separate. For example, the promoted CRC32 table lists APX_F and Varcha still checks SSE4.2 for instruction availability. A missing classification does not indicate a baseline operation.

The x86 `options` word uses all 64 bits. `Profile::extensions`, `Profile::extensions_1` and `Profile::extensions_2` supply three independent 64-bit masks. The `RTM` and `HLE` bits describe instruction availability. `DEFAULT` and all three generic presets enable both. For manual profiles use `.with_extensions(ALL_EXTENSIONS).with_extensions_1(SYSTEM_EXTENSIONS)`. [Named processor baselines](PROCESSORS.md) leave both clear because CPUID exposure can vary with platform configuration. Set the observed bits explicitly. Recognition of lock-elision prefixes remains independent of this setting. See [XOP](XOP.md) and [the other vendor extensions](VENDOR.md) for additional bits. Six [generation bits](GENERATIONS.md) in `extensions_2` name a processor before CPUID and mark later forms unavailable.

[XBEGIN](https://www.felixcloutier.com/x86/xbegin) carries a signed 16- or 32-bit displacement. `relative_target_bits` gives 32 for both legacy modes and 64 for long mode. Even a 16-bit displacement retains high target bits. `xbegin(profile, fallback, bits)` sets the displacement width. With `select` use `BRANCH16` for a 16-bit field or `NEAR` for 32 bits. The [layout tests](../../crates/disasm/tests/extensions.rs) check promotion, fixup bases and refusal when the target is unreachable. The conditional edge names the encoded fallback. Nested transactions, restoration of machine state and the conditional abort status in EAX require execution context.

XABORT, XBEGIN and XEND require RTM. [XTEST](https://cdrdv2-public.intel.com/874247/334569-090-sdm-vol-2d.pdf#page=75) accepts HLE or RTM. It writes ZF and clears the other arithmetic flags. The default decoder retains 66, F2 and F3 before XEND and XTEST as unavailable combinations with a #UD diagnostic. Strict mode rejects them. The [tests](tests/rtm.rs) check all four feature combinations, prefix handling, negative fallback targets, all imm8 abort codes and 1,548 LLVM MC assemblies of XABORT, XEND and XTEST.

## NOPs, prefetch and lock elision

See the [processor and diagnostic guide](../../coverage/x86-profiles.md) for the nine named model baselines, checked privilege requirements, and differences from the Haruspex archive labels. The [flag evidence](FLAGS.md) has a separate scope and reproduction instructions.

The default decoder recognizes the ModRM, address and displacement of wide NOPs and the adjacent hint space. Use [`hint_status`](src/hints.rs) to distinguish assigned encodings, reserved aliases, invalid register operands and documented inactive hints. `STRICT_ENCODING` (profile bit 55) rejects reserved hints, invalid register forms of 0F 0D or 0F C7 /1, opcode 82 in 64-bit mode and illegal LOCK combinations. The reserved classification alone does not predict a CPU exception.

| Encoding | Interpretation |
|---|---|
| 0F 1F /0 | [Wide NOP](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1445), register or memory. A displayed memory address describes the encoded operand. The instruction does not read it. |
| 0F 18 memory | /0–3 select PREFETCHNTA, T0, T1 and T2. /4 selects [PREFETCHRST2](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/movrs/movrs-isa.xed.txt) with `MOVRS`. /6 and /7 select [PREFETCHIT1 and PREFETCHIT0](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1699). These last two are inactive without PREFETCHI or without a 64-bit RIP-relative address. |
| 0F 1C /0 and F3 0F 1E | [CLDEMOTE](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=842) requires a memory operand and no mandatory prefix. Register forms of F3 0F 1E /1 select [RDSSPD or RDSSPQ](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1843). FA and FB select ENDBR64 and ENDBR32. F3 REX.W 0F 1E F8 selects [IBHF](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/ibhf/ibhf-isa.xed.txt) with `IBHF`. Missing CLDEMOTE or CET_SS makes the respective CLDEMOTE or RDSSP hint inactive. Runtime CET state is unknown. |
| Other 0F 18–1F | [Reserved NOP space](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2995) uses `reservednop r/m, reg` to expose both fields. This includes unused /1–7 of 0F 1F and the former [MPX space](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2984) on profiles without MPX semantics. |
| 0F 0D memory | /0 is PREFETCH, /1 [PREFETCHW](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1701) and /2 [PREFETCHWT1](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=2938). For compatibility with iced, /3 uses PREFETCHW and /4–7 use PREFETCH with reserved status. `AMD_PREFETCH` (bit 56) selects [AMD's /2–7 aliases of /0](https://www.scs.stanford.edu/~zyedidia/docs/x86/amd-manual-v3.pdf#page=325), including in strict mode. Register forms are unavailable. |

Bits 58–61 of the profile enable `PREFETCHW`, `PREFETCHWT1`, `PREFETCHI` and `CLDEMOTE`, respectively. PREFETCH uses the PREFETCHW feature. An inactive hint remains encodable. Use the original instruction bytes or exact replay when preserving alignment padding. Canonical encoding may shorten displacements and remove redundant prefixes. The effective optional F2, F3 and redundant 66 are represented by `HINT_F2`, `HINT_F3` and `HINT_66` on covered forms.

For the MOVRS and IBHF slots, disabling the feature restores the two-operand `reservednop` reading. `FORCE_RESERVED_NOP` takes precedence over both. With `P5_REP` in 16- or 32-bit mode, the first F2 or F3 wins on strings and LOOPcc. On E0 or E1, that prefix selects LOOPNE or LOOPE respectively. Without this option, the last repeat prefix wins and the opcode selects the branch condition. These rules follow [XED's Pentium and Pentium Pro examples](https://github.com/intelxed/xed/tree/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/tests/tests-base). Canonical assembly keeps one effective repeat prefix and encodes the semantic condition in the opcode. Byte replay retains every original prefix. The selection models this dialect only.

[`hle`](src/hints.rs) recognizes [XACQUIRE and XRELEASE](https://cdrdv2-public.intel.com/858449/334569-088-sdm-vol-2d.pdf#page=25) on supported locked memory operations and implicitly locked memory XCHG. F3 also selects XRELEASE on memory stores using MOV 88, 89, C6 or C7 without LOCK. If both hints appear the last one wins. Canonical encoding follows the pinned iced order, with LOCK before F2 or F3, matching all 679 HLE fixture rows. LLVM MC uses the reverse order. Both `F0 F2 01 08` and `F2 F0 01 08` decode to `xacquire lock add dword ptr [rax], ecx`. [The tests](tests/hints.rs) cover prefix order, typed assembly, aliases, overlapping operations and 34,560 combinations of modes, prefixes and ModRM bytes.

## Wide compare-exchange and legacy aliases

[0F C7 /1](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=897) selects `cmpxchg8b m64` in all three modes. In 64-bit mode W=1 selects `cmpxchg16b m128`. Profile bits 57 (`CX8`) and 62 (`CX16`) enable these operations independently. Both read and write the memory operand and update only ZF. The compare and replacement register pairs are implicit. CMPXCHG16B requires a 16-byte aligned address at execution. The decoder does not assume the runtime address is aligned.

Both support explicit LOCK. Intel's [HLE list](https://cdrdv2-public.intel.com/858449/334569-088-sdm-vol-2d.pdf#page=25) includes CMPXCHG8B only. A decoded F2 or F3 on CMPXCHG16B remains an ordinary prefix. ModRM.mod=3 is an invalid operand. By default the decoder exposes the raw r/m register at the width of one register-pair member for diagnostics, with `available = false`. There is no register instruction to assemble. [The tests](tests/cmpxchg.rs) cover lengths, aliases, REX2 addressing, LOCK and both dialects of LLVM MC on 20 address variants. On the two locked address-size overrides LLVM emits 67 F0 while Varcha emits F0 67.

In 16- and 32-bit modes [opcode 82](https://cdrdv2-public.intel.com/868136/252046-081-sdm-change-document.pdf#page=662) has the same eight byte-immediate ALU operations as 80. The form ID preserves 82 when reconstructing an existing instruction. Typed selection continues to prefer ordinary opcodes. Long mode retains the 82 structure as unavailable with an invalid-mode diagnostic. [D6](https://cdrdv2-public.intel.com/874250/253669-090-sdm-vol-3b.pdf#page=452) in legacy modes is SALC, which reads CF and sets AL to FF or 00 without changing flags. In long mode D6 is UDB. Like UD2, UDB is an encodable trap with an invalid-opcode diagnostic, including under strict decoding.

## Scalar BMI and double shifts

The scalar selector uses VEX for ANDN, BEXTR, BLSI, BLSMSK, BLSR, BZHI, MULX, PDEP, PEXT, RORX, SARX, SHLX and SHRX when possible. A high APX register or an explicit supported NF request selects the promoted form. The VEX forms require BMI1 or BMI2 independently of AVX. As specified for [ANDN](https://www.felixcloutier.com/x86/andn), L must be zero and W is ignored outside long mode. Here mode 16 describes the default operand and address sizes, without deciding whether execution is in real mode.

Legacy [SHLD](https://www.felixcloutier.com/x86/shld) and SHRD accept a CL count or an immediate byte. Counts are masked to five bits for 16- and 32-bit operands and six bits for 64-bit operands. Zero preserves flags, and a masked count above 16 for a word operand leaves the result and status flags undefined. A fourth operand or NF selects APX. [The scalar tests](tests/bmi.rs) check W, L, prefix restrictions, feature removal, flag counts, edits and 76 LLVM MC examples in Intel and AT&T syntax.

## Identity, editing and effects

A form ID is an unsigned 32-bit value local to the x86 target. The low ten bits and the map extension at bits 30–31 select a normalized opcode key. Bits 30–31 encode 1 for APX and scalar BMI keys 0x400–0x5FF and map 0F38 keys 0x600–0x7FF, 2 for 0F3A and XOP and 3 for AMX, Knights Corner and EVEX maps 5 and 6. The normalized keys for the last four families start at 0xC00, 0xD00, 0xE00 and 0xF00 respectively. Bits 10–13 encode the group or SIMD variant, including the mandatory prefix, W distinctions and scalar memory forms. Bits 14–17 select width. Bits 18–21 distinguish NF, NDD, REX2 and EVEX. Bit 22 selects the PPX hint. Bits 23–26 distinguish the source conditions of CCMP and CTEST. Bits 27–29 distinguish fixed x87 opcodes using ModRM.rm, and grouped EVEX shifts and prefetches using ModRM.reg. Bit 27 also distinguishes APX ZU on SETcc and immediate IMUL, the AMD interpretation of 0F 0D /2–7 and UDB from SALC. The opcode key distinguishes standard vector EVEX from APX. Existing keys are append-only. Preserve the profile and modifiers with a form. For example, the address-size override affects count-register branches.

BND fields occupy 341–356. REX2.R4 control and debug fields occupy 357–388. Use `Register` constructors for register IDs. The 8/16/32/64-bit GPRs use consecutive groups of 32 starting at 1, followed by AH through BH at 129. XMM0–15 and YMM0–15 start at 133 and 149. XMM16–31 and YMM16–31 start at 165 and 181. ZMM0–31 start at 197 and explicit K0–7 at 229. ST(0)–ST(7) use IDs 237–244. MM0–MM7 use 245–252 via `Register::mm`. Segment register IDs are 253–258. IDs 259–260 preserve reserved field values in decoded records only. TMM0–7 use 261–268. Control and debug fields occupy 269–332 in two width banks. TR0–7 occupy 333–340. Use `Register::tmm`, `cr`, `dr` or `tr` to preserve the register class.

`exact` takes a decoded template. `from_code` constructs a form from an ID and typed operands. Both can take `i.operands()` directly from a decoded instruction, including one backed by a temporary stack buffer. The constructors copy register, memory, immediate and absolute target values into an independent `Instruction<'static>` with an empty source span. Borrowed byte operands are unsupported on x86.

`alu`, `mov`, `lea`, `packed`, `scalar_fp`, `jcc`, `call`, `jump`, `cmov`, `setcc` and the stack helpers select common forms. The separate layout driver binds labels. `encode` stages output and checks operands, feature availability, capacity and ranges. Canonical encoding may shorten displacements, VEX prefixes or redundant legacy prefixes. This can leave a forward rel8 target out of reach, in which case the caller can request promotion where supported. `encode_fields` returns the new spans. Use facade replay for unchanged original bytes. After directly editing a record, use `analyze` to refresh explicit effects and decode the emitted bytes to obtain updated field offsets and formatting.

Effects use operand-index masks and architectural RFLAGS bit positions. They describe explicit operands and selected flag effects. Implicit register, memory and system-state coverage is partial. `flags(i, known_cl)` distinguishes conditional preservation from definite overwrites. With an unknown count the possible masks can overlap.

### Undefined flags

`flags_for` and `flags_with` preserve the architectural answer and optionally return evidence for individual undefined bits. No processor is chosen automatically. A `Refinement` separates constant bits, prior RFLAGS, the low half of a product and the destination result. Supply incoming flags or a product via `FlagInputs`. For selected [Ryzen BMI encodings](FLAGS.md#result-parity), `with_result(value)` resolves `from_result` using the low byte. For [immediate shifts](FLAGS.md#immediate-shifts) and [shifts by CL](FLAGS.md#single-shifts-by-cl), OF can depend on one or two original operand bits. A known CL also supplies the low byte of an overlapping destination. At a masked byte-shift count of eight, `carry_operand_mask` can select the original operand bit that becomes CF. Use `with_operand(value)` to resolve both flags. For immediate rotates of [registers](FLAGS.md#immediate-register-rotates) or [direct memory](FLAGS.md#immediate-memory-rotates) and CL-count rotates of [registers](FLAGS.md#register-rotates-by-cl) or [direct memory](FLAGS.md#memory-rotates-by-cl), `overflow` reports an XOR of selected input bits. Supply the original operand with `with_operand(value)` and the incoming CF with `with_carry(cf)`. Uncovered bits stay unspecified. An unresolved CL can retain a nonzero-count guard for shifts. A rotate needs the count to select OF inputs. The processor-specific rules apply only on successful execution in long mode, excluding APX and LOCK forms.

The [libLISA study](https://liblisa.nl/) distinguishes the following models. The linked project records describe which forms were sampled. No stepping or microcode is assumed for those profiles.

| Model | Nonzero SHL, SHR, SAR | MUL and IMUL |
|---|---|---|
| Ryzen 3900X and 7700X | AF set | SF, PF, ZF and AF retain their incoming values |
| Core i9-13900 P-core and Xeon Silver 4110 | AF clear | SF and PF from product, ZF and AF clear |
| Core i9-13900 E-core | AF clear | SF, PF and ZF from product, AF clear |

[Shift fields](https://github.com/valeria-org/architectura/blob/a89a10c2ad9cbc7877f8fcbb0df2f8b7b671590b/architectura/semantics/x86/scalar_shifts_bitops.asem#L26-L32) and [unary products](https://github.com/valeria-org/architectura/blob/a89a10c2ad9cbc7877f8fcbb0df2f8b7b671590b/architectura/semantics/x86/integer_arithmetic.asem#L21-L27) cover 8-, 32- and 64-bit register or memory sources. Binary and immediate IMUL cover 32 and 64 bits, including both immediate encodings. For [register AND, OR, XOR and TEST](https://github.com/valeria-org/architectura/blob/a89a10c2ad9cbc7877f8fcbb0df2f8b7b671590b/architectura/semantics/x86/scalar_alu.asem#L83-L86), the covered profiles clear AF at 8, 32 and 64 bits. The [register comparison](FLAGS.md#auxiliary-carry-on-register-logic-and-shifts) and [direct memory shifts](FLAGS.md#shifts-with-a-direct-memory-operand) list precise exceptions on Ryzen 7700X and Xeon Silver 4110. An absent computation leaves AF unresolved. Other architectural results, including the known ZF and PF from XOR of a register with itself, stay intact.

The sixth profile, `Intel9600KFHypervisor`, is restricted to [eight local arithmetic samples](../../coverage/x86-9600kf.md). It includes two 16-bit SHL selections. This evidence does not extend the five profiles above.

## x87 floating point

`Register::st(n)` addresses an 80-bit stack register relative to TOP. The typed `x87` constructor selects the operation by register order and memory width. It accepts both explicit register operands or one ST(i) when ST(0) is fixed. The decoded record keeps ST(0) explicit for comparisons and FXCH even when the assembler spells just ST(i).

```rust
use varcha_core::{Operand, Result};
use varcha_x86::{DEFAULT, Register, X87Op, X87StackEffect, encode, x87, x87_stack};

fn example() -> Result<()> {
    let m = Register::RAX.memory(8, 80);
    let load = x87(DEFAULT, X87Op::Fld, &[Operand::Mem(m)])?;
    let add = x87(DEFAULT, X87Op::Faddp, &[Register::st(1)?.into()])?;
    let mut out = [0; 3];
    assert_eq!(encode(&load, 0, &mut out)?, 3);
    assert_eq!(out, [0xdb, 0x68, 8]);
    assert_eq!(x87_stack(&add), Some(X87StackEffect::Pop));
    Ok(())
}
```

In the D8–DF escapes, groups 0–7 select memory forms and groups 8–15 select register forms. Register indices remain editable. Fixed opcodes such as FLDPI and FSQRT preserve the low three ModRM bits in the form ID. Width tags 7, 9 and 11 denote 28, 94 and 108 bytes. Tags 10 and 14 directly denote byte counts. The environment is 14 or 28 bytes, and saved state is 94 or 108 bytes. [Intel XED at 65b44abb](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/xed-isa.txt#L282-L303) confirms that REX.W overrides 66h for the long environment in 64-bit mode.

The `NO_X87` option excludes the escape opcodes and WAIT. `NO_SSE3` excludes FISTTP. `NO_CMOV` excludes integer CMOVcc, FCMOVcc and the FCOMI/FUCOMI families including popping forms. See [XED feature records](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/cpuid.xed.txt#L51-L66). The opt-outs occupy bits 10–12. `ALL_OPTIONS` is the accepted mask including exclusions. With a disabled feature decoding still returns the complete record and sets `available = false`. Encoding or constructing it returns `Profile`.

The decoder consumes 9Bh WAIT separately from a following FN instruction. The assembler provides the non-waiting forms, so construct FINIT as WAIT followed by FNINIT. `x87_stack` reports TOP changes, including double pops, rotation, resets, restores and conditional pushes for [FPTAN](https://www.felixcloutier.com/x86/fptan) and [FSINCOS](https://www.felixcloutier.com/x86/fsincos). VM stack counts stay empty. FCMOVcc records a conditional destination read/write and the source RFLAGS. [FCOMI and FUCOMI variants](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/xed-isa.txt#L1502-L1521) update ZF, PF and CF and clear AF, SF and OF on successful completion. [`x87_condition`](INSTRUCTION-INFO.md#x87-status-word-conditions) describes the status-word conditions C0 through C3 separately, including quotient results that depend on C2.

The [x87 tests](tests/x87.rs) include 43 LLVM examples and exercise all 2,048 ESC and ModRM pairs per mode with sufficient trailing input. Each mode recognizes 1,863 combinations and rejects 185 reserved combinations. The [historical forms](X87-HISTORICAL.md) DB E5, DF E1 and DF E2 have a separate availability bit. Across the two operand sizes the tests encounter 151 distinct ESC forms before prefix variants, plus WAIT. They preserve alternate encodings including [XED's undocumented FSTP and FSTPNCE](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/xed-isa.txt#L255-L280). These checks establish internal consistency. The optional [LLVM comparison](tests/x87_inventory.rs) independently assembles 708 x87 and WAIT cases, checks canonical bytes, then reassembles both Intel and AT&T output. LLVM MC 21.1 with APX addressing support was used.

```sh
cargo test -p varcha-x86 --all-features --test x87_inventory -- --ignored --nocapture
```

## APX stack and conditional operations

The [APX inventory](APX-CENSUS.md) links 2,460 encoding patterns to one or more independent examples per pattern. The [XED stream comparison](APX-XED.md) reports canonical byte changes and 670 differences between XED labels and the revision 7 feature tables. [Explicit MSR](MSR.md) and [tile memory](AMX.md) have separate field checks.

The `APX` profile bit enables APX_F and APX_NCI_NDD_NF by default. [Intel APX revision 7, `3.1.4.3](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=42) specifies that Intel processors advertising APX_F also advertise APX_NCI_NDD_NF. All of these instructions require 64-bit mode.

Use the `NO_NCI_NDD_NF` exclusion (bit 44) for a synthetic APX_F-only target. It disables conditional operations and many promoted integer forms even for ND=NF=0. ADCX, ADOX and the promoted BMI instructions need the optional bit only when using NDD or NF. REX2, JMPABS, stack pairs, KMOV and CMPccXADD remain available with their other prerequisites. See [Intel chapter 6, ADCX](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=134) and [the ANDN footnote](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=144).

Positive profile bits 45–54 are `ADX`, `MOVBE`, `MOVRS`, `MOVDIRI`, `MOVDIR64B`, `ENQCMD`, `INVPCID`, `VMX`, `CET_SS` and `CMPCCXADD` in order. CRC32 uses `SSE42`. The promoted encodings inherit applicable scan, population count, BMI and mask-register feature bits. KMOVB uses AVX512DQ, KMOVW uses AVX512F and KMOVD/Q use AVX512BW. Availability models instruction support only. No privilege, OS or memory-state check is performed.

`jmpabs(profile, target)` carries an absolute 64-bit target in the immediate field. `is_jmpabs` distinguishes it from relative branches. Relocation preserves that target unless explicitly rebound. REX2.W is forbidden on this opcode, and unused register extensions canonicalize to zero. See [Intel `3.1.3.3](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=37) and the [reserved REX2 rows](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=23).

`cfcmov` builds the two-operand forms. `cmov_ndd` takes the destination, false register, true register or memory and a fault-suppression choice. `conditional_move_effects(i, rflags)` resolves the explicit accesses for each path. On a false condition, CFCMOVcc suppresses memory loads and stores, and a two-operand register destination receives zero. Three-operand CMOVcc still accesses its memory source. The raw EVEX.NF selector here does not produce an `NF` modifier. See [Intel Table 3.5](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=38).

Use `setzu` for SETcc with upper-register zeroing. The `ZU` modifier (bit 25) also applies to IMUL with an immediate. The selector accepts `setzuge`, for example, or `setge` with `Modifiers::ZU`. On other promoted arithmetic instructions an extra destination selects NDD. A valid `NF` operation leaves arithmetic flags unchanged. `condition` on CMPccXADD identifies the test of the comparison result. Its structural effects read all operands, write memory and the comparison register, and replace arithmetic flags.

EVEX memory addressing can extend the integer base and index to R31 via B4 and X4. VSIB still uses V4 for the vector index. Register r/m selects B4 for GPRs and X3 for vectors. Explicit GPR destinations can use R4. K registers selected by ModRM.reg require both R bits zero as in [XED MASK_R](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx512f/avx512-reg-table-mask.txt). These distinctions follow [Intel Table 3.3](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=32). Promoted scalar instructions retain unscaled byte displacements. Ordinary EVEX vector memory retains its tuple scaling.

The `push2`, `pop2`, `push2p` and `pop2p` constructors take two 64-bit GPRs in execution order. Neither may be RSP and POP2 destinations must differ. A matching pop reverses the order of the push operands. EVEX.ND enables the first register field here, so these instructions expose no NDD modifier. A pair changes RSP by 16 bytes and requires a 16-byte aligned stack at execution. The static effects cover both explicit operands and preserve the arithmetic flags. The decoder cannot check stack alignment. See [Intel chapter 9](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=318) and XED's pinned [POP2](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/apx-f/apx-f-isa.xed.txt#L22026-L22053) and [PUSH2](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/apx-f/apx-f-isa.xed.txt#L22165-L22192) patterns.

The `PPX` modifier in bit 24 marks the balanced push/pop performance hint. For pairs it uses EVEX.W. For `pushp` and `popp` it uses REX2.W with 50+rd or 58+rd. Single-register forms permit RSP. A preceding 66h cannot override REX2.W. Legacy REX.W still selects ordinary PUSH or POP. The [stack tests](tests/apx.rs) include 18 LLVM 21.1 vectors and cover every register pair. LLVM's assembler also accepts `push2 rax, rsp` and `pop2 rax, rax`. Varcha rejects these under Intel's invalid-opcode rules.

The `ccmp` and `ctest` constructors accept a `SourceCondition`, an RFLAGS mask of default OF, SF, ZF and CF values and two operands. `conditional_compare` returns the condition and default mask. Modifier bits 28–31 hold `SCC` and bits 32–35 hold `DFV` in CF, ZF, SF, OF order from low to high. Changing the default values preserves the form. Conditions 10 and 11 mean always true and always false. A false predicate copies the default CF into PF, clears AF and still accesses any memory operand. Static effects retain constants common to both paths, and AF is marked undefined if CTEST can execute. `conditional_effects(i, rflags)` selects the exact path given incoming flags. See [Intel chapter 8](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=282) and [XED's CCMP rules](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/apx-f/apx-f-isa.xed.txt#L4082-L4149).

The [conditional tests](tests/conditional.rs) include 19 LLVM 21.1 encodings, the 16 × 16 condition/default combinations and separate checks of [CTEST F6/F7 groups /0 and /1](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/apx-f/apx-f-isa.xed.txt#L13422-L13592). Both groups preserve their identities. The typed constructor chooses /0. Canonical encoding drops ignored W on byte forms and redundant pp=66 on 64-bit comparisons.

The optional [APX inventory](tests/apx_inventory.rs) uses `llvm-mc` on PATH (tested with LLVM 21.1). It checks all 3,846 legal stack register combinations and 9,216 conditional comparisons across all predicates, flag defaults and widths. Each case must reproduce LLVM's bytes both through Varcha encoding and through LLVM reassembly of Varcha's Intel text.

The [promoted APX regressions](tests/apx_promoted.rs) check flags, feature removal, illegal fields and relocation. The separate [LLVM inventory](tests/apx_promoted_inventory.rs) covers 1,261 examples and 691 distinct form IDs, with reassembly of both Intel and AT&T text. For 16 EVEX SETcc memory examples LLVM MC 21.1 chooses a four-byte displacement for +77. The test checks the original bytes and Varcha's shorter unscaled disp8 under [Intel `3.1.2.3](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=26). The pinned [XED APX rules](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/apx-f/apx-f-isa.xed.txt) provide an additional reference for legal fields. The flag checks follow the documented [BEXTR](https://www.felixcloutier.com/x86/bextr) and [BLSI](https://www.felixcloutier.com/x86/blsi) results, including the cleared CF and OF for BEXTR and data-dependent CF for BLSI.

```sh
cargo test -p varcha-x86 --all-features --test apx_inventory -- --ignored --nocapture
cargo test -p varcha-x86 --all-features --test apx_promoted_inventory -- --ignored --nocapture
```

## EVEX arithmetic, masking and relocation

The typed builders `evex_packed`, `evex_scalar_fp`, `evex_move` and `evex_compare` select common forms. Use `EvexMove::Movss` or `Movsd` for scalar memory transfers and `ScalarFp::Movss` or `Movsd` for three-register scalar moves. Other supported forms are accessible through `exact` and `from_code`.

```rust
use varcha_core::Operand;
use varcha_x86::{DEFAULT, EvexOptions, Packed, Register, evex_packed, encode};

fn main() -> varcha_core::Result<()> {
    let m = Register::RAX.memory(508, 32);
    let options = EvexOptions { mask: 2, broadcast: true, ..Default::default() };
    let i = evex_packed(DEFAULT, Packed::Paddd, Register::zmm(21)?,
                        Register::zmm(17)?, Operand::Mem(m), options)?;
    let mut out = [0; 15];
    let n = encode(&i, 0, &mut out)?;
    assert_eq!(&out[..n], &[0x62, 0xe1, 0x75, 0x52, 0xfe, 0x68, 0x7f]);
    Ok(())
}
```

In this example, `vpaddd zmm21{k2}, zmm17, dword ptr [rax + 0x1fc]{1to16}` uses a four-byte broadcast element. The encoded displacement is 127 because the address offset is 508 bytes. `Memory.displacement` always uses bytes. The encoder selects compressed disp8 only for an exact multiple of the tuple size with a signed eight-bit quotient. This also applies to scalar inputs, conversion sources and fixed 128-bit shift counts. PC-relative and base-free fields retain their full width. See the [Intel SDM EVEX format and compressed displacement rules](https://cdrdv2-public.intel.com/843847/253666-sdm-vol-2a-dec-24.pdf#page=67).

`evex_options` returns the decoded decorators. In `Instruction.modifiers`, bits 16–18 select a writemask from K1–7 or zero for no masking. Bits 19 and 20 select zeroing and broadcast. Bits 21–23 encode `Rounding`, with zero for no rounding override or SAE. With a merging mask, a vector register destination is read and written. Zeroing removes the old destination read. A masked store suppresses inactive lanes and a masked comparison clears inactive mask-result bits. The writemask selector lives in the decorators, outside the explicit operand masks. An explicit comparison destination such as K0 is a register operand.

All modeled standard EVEX operations require AVX512F. Scalable packed 128/256-bit variants additionally require AVX512VL. Fixed-width insert/extract and scalar operations can use XMM operands without AVX512VL. Selected operations require AVX512BW, AVX512DQ or another extension as specified in the corresponding map's `requires` function. AVX512F does not automatically enable those extensions.

`Evex0f::build` accepts an exact operation, the larger vector width in bits, operands in Intel order and `EvexOptions`. For example, `Evex0f::PROLD` takes a destination register, register or memory source, and `Operand::Imm` in 0–255. Encoded forms include immediate shifts and rotates, comparisons writing masks, scalar integer conversions and narrow moves. `Evex0f::MOVQ_FROM_GPR` and `Evex0f::MOVQ` preserve the two distinct load forms even for a memory source. Equal register inputs to EVEX XOR or integer subtraction have no source dependency. A merging mask still reads the old destination.

## AVX10 extensions

`AVX10` is bit 54 of `extensions_1`. Generic presets enable it. `Vmovrs::build` supports VMOVRSB, W, D and Q under `MOVRS` in 64-bit mode. The suffix sets mask granularity. A memory source spans the full vector, and a merging mask reads the old destination. `Simd38::Sm4key4` and `Sm4rnds4` support EVEX under `SM4` and `AVX10`. VEX requires `SM4` and AVX. EVEX SM4 takes no mask, broadcast or rounding modifier. Intel and GAS output preserve the EVEX choice at widths where both encodings exist.

See [Intel's SM4 table](https://cdrdv2-public.intel.com/865891/319433-059-architecture-instruction-set-extensions-programming-reference_2025-0930.pdf#page=112), [XED's MOVRS patterns](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/movrs/movrs-isa.xed.txt) and the [1,272 independent LLVM examples](tests/avx10.rs). The family switch has no implication for runtime OS state.

The [AVX10 guide](AVX10.md) covers the versioned and independent feature paths, [auxiliary conversions](AVX10-AUX.md), [bit matrix and butterfly instructions](AVX10-MATRIX.md) and [AVX10.3](AVX10-3.md). The [comparison report](XED-MORE.md) distinguishes pinned XED declarations from LLVM MC examples. The [active XED inventory](XED-INVENTORY.md) covers all 9,248 distinct IFORMs and records the differences between default and strict decoding.

## EVEX maps 5 and 6

[FP16](src/map56.rs) covers 218 form IDs, including complex operations, scalar and packed arithmetic, conversions, comparisons, FMA orderings and half-width moves. `Fp16::build` uses the width of the wider side of a conversion. A 512-bit `Fp16::Cvtph2pd` uses a 128-bit source, or one 16-bit element broadcast eight ways. Complex arithmetic uses 32-bit real/imaginary pairs and rejects a destination that aliases either source. See [Intel's AVX-512 FP16 guide](https://cdrdv2-public.intel.com/678970/intel-avx512-fp16.pdf) and the [regression cases](tests/fp16.rs).

```rust
use varcha_x86::{DEFAULT, EvexOptions, Fp16, Register, Rounding, encode};

fn example() -> varcha_core::Result<()> {
    let options = EvexOptions { mask: 7, zeroing: true,
        rounding: Some(Rounding::TowardZero), ..Default::default() };
    let ops = [Register::zmm(31)?.into(), Register::zmm(19)?.into(), Register::zmm(17)?.into()];
    let i = Fp16::Addph.build(DEFAULT, 512, &ops, options)?;
    let mut out = [0; 6];
    assert_eq!(encode(&i, 0, &mut out)?, 6);
    assert_eq!(out, [0x62, 0x25, 0x64, 0xf7, 0x58, 0xf9]);
    Ok(())
}
```

All these forms require `AVX512FP16` and `AVX512F`. Shorter packed forms additionally require `AVX512VL`. The [LLVM 21.1 inventory](tests/fp16_inventory.rs) checks 1,644 Intel and AT&T examples across 217 IDs. LLVM selects opcode 10h for register VMOVSH. The [fixed tests](tests/fp16.rs) also exercise its 11h reverse form.

## Vector map 0F38

Outside long mode a three-byte VEX source register uses only the low three bits of the inverted `vvvv` field. A reserved `vvvv` field must still encode 1111b. The two-byte prefix has a different rule because its second byte also distinguishes LDS. See [Intel SDM Vol. 2A `2.3.5.6](https://cdrdv2-public.intel.com/843847/253666-sdm-vol-2a-dec-24.pdf#page=46).

`Fma::build` accepts the mathematical variant, operand order and floating-point shape. Use `None` for VEX or `Some(options)` for EVEX. All 60 FMA3 mnemonics are supported in both families. The accumulator is a source even with zeroing. [Intel XED's packed single-precision examples](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx512f/avx512-foundation-isa.xed.txt#L3005-L3041) distinguish rounding on a register operand from broadcast on a memory operand.

```rust
use varcha_x86::{DEFAULT, EvexOptions, FloatShape, Fma, FmaOp, FmaOrder,
                 Register, Rounding, encode};

fn example() -> varcha_core::Result<()> {
    let op = Fma { op: FmaOp::Add, order: FmaOrder::Order231, shape: FloatShape::Ps };
    let options = EvexOptions { mask: 1, zeroing: true,
        rounding: Some(Rounding::Down), ..Default::default() };
    let i = op.build(DEFAULT, Register::zmm(19)?, Register::zmm(26)?,
                     Register::zmm(31)?.into(), Some(options))?;
    let mut out = [0; 6];
    assert_eq!(encode(&i, 0, &mut out)?, 6);
    assert_eq!(out, [0x62, 0x82, 0x2d, 0xb1, 0xb8, 0xdf]);
    Ok(())
}
```

`Simd38::build` takes a `VectorEncoding`, vector length in bits and explicit operands in Intel order. It covers integer widening and narrowing, min/max and multiply, blends, permutes, variable shifts and rotates, population counts, comparisons, explicit mask conversions, broadcasts, compress/expand, dot products and selected BF16 conversions. Use the wider vector length for a width-changing conversion. For example, `Pmov(WidthPair::WordQword)` with VL 512 narrows eight qwords to a 128-bit register or memory operand. Compressed displacement for that memory operand counts 16-byte units. By contrast [VPCOMPRESSD](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx512f/avx512-foundation-isa.xed.txt#L7922-L7933) counts four-byte elements. Expand/compress memory width is the maximum access width. A runtime mask determines the actual count.

[PTEST](https://www.felixcloutier.com/x86/ptest), VPTEST and VTESTPS/PD read both operands, write CF and ZF and clear OF, SF, AF and PF. Mask-producing comparisons write their explicit K destination. Blend instructions use the mask as a selector. A legacy variable blend has implicit control register XMM0, which stays outside the explicit operand masks. The effects describe arithmetic flags and whole operands. They do not model per-lane activity, MXCSR or arithmetic exceptions.

The positive profile bits 13–25 are `SSSE3`, `SSE41`, `SSE42`, `FMA`, `F16C`, `AVX512CD`, `AVX512VNNI`, `AVX512BITALG`, `AVX512VPOPCNTDQ`, `AVX512VBMI`, `AVX512VBMI2`, `AVX512IFMA` and `AVX512BF16` in order. VEX FMA3 and VCVTPH2PS require AVX together with FMA or F16C respectively. AVX2 supplies AVX. The VEX register-source forms of VBROADCASTSS/SD require AVX2, while their memory forms only need AVX. Features describe instruction support independently of OS state.

[Evex38](src/map2.rs) adds VP2INTERSECT, VAES, GFNI multiplication, AVX-512ER, four-register arithmetic and VSIB gathers, scatters and prefetches. Use the larger of data and vector-index widths. A gather cannot use the same physical vector for the destination and the index. A VSIB index is required even for a base-free address. EVEX.V' supplies index bit 4, and vector index 4 is valid. Address size must be 32 or 64. Use a nonzero mask without zeroing. The memory width and compressed displacement multiplier describe one data element.

```rust
use varcha_core::Operand;
use varcha_x86::{DEFAULT, Evex38, EvexOptions, Register, encode};

fn example() -> varcha_core::Result<()> {
    let mut m = Register::gpr(13, 64)?.memory(508, 32);
    m.index = Register::zmm(20)?.id();
    m.scale = 4;
    let options = EvexOptions { mask: 3, ..Default::default() };
    let ops = [Register::zmm(30)?.into(), Operand::Mem(m)];
    let i = Evex38::PGATHERDD.build(DEFAULT, 512, &ops, options)?;
    let mut bytes = [0; 8];
    assert_eq!(encode(&i, 0, &mut bytes)?, 8);
    assert_eq!(bytes, [0x62, 0x42, 0x7d, 0x43, 0x90, 0x74, 0xa5, 0x7f]);
    Ok(())
}
```

[Prefetch instructions](https://www.felixcloutier.com/x86/vgatherpf0dps:vgatherpf0qps:vgatherpf0dpd:vgatherpf0qpd) carry a memory operand with no explicit data read or write. The explicit-access masks omit implicit effects, including gather/scatter mask progress, the partner register in VP2INTERSECT and the other members of four-register groups. Profile bits 38–43 are `VAES`, `AVX512ER`, `AVX512VP2INTERSECT`, `AVX5124VNNIW`, `AVX5124FMAPS` and `AVX512PF` in order.

For VEX gathers pass the destination, memory operand and vector mask to `Simd38::build`. The length is the wider of the index and data vectors. For example, `VPGATHERQD` with L=1 selects YMM indices and XMM data and mask. All three register numbers must be distinct. The default profile preserves conflicts with `invalid_operand` and `available = false`. Strict mode rejects them. The 16-bit address format cannot carry VSIB.

The supplementary profile word reserves bits 24–30 for `AVX_VNNI`, `AVX_VNNI_INT8`, `AVX_VNNI_INT16`, `AVX_NE_CONVERT`, `AVX_IFMA`, `SHA512` and `SM4` in order. Each needs AVX. The VEX.128 AES rounds use AES and AVX, while VEX.256 needs VAES and AVX. Intel and AT&T output prints `{vex}` when LLVM would otherwise select EVEX and change feature requirements.

`RAO_INT` (extension bit 18) enables AADD, AAND, AXOR and AOR. They read and update 32- or 64-bit memory and preserve arithmetic flags. The selector chooses the APX map-4 form for R16–R31, which also requires APX. The [RAO-INT reference](https://x86-64.net/insn/aadd/) lists the corresponding encodings. Execution prerequisites such as natural alignment depend on runtime addresses.

[Key Locker](src/keylocker.rs) uses `KL`, `AESKLE` and `WIDE_KL` in extension bits 19–21. LOADIWKEY requires KL and ring 0. ENCODEKEY and the AES handle operations additionally require AESKLE, with WIDE_KL for eight-block forms. The check models CPU features, leaving control register and wrapping-key state to the caller. [LOADIWKEY](https://www.felixcloutier.com/x86/loadiwkey) uses the register form of F3 0F 38 DC. A memory source selects AESENC128KL instead. The 128- and 256-bit handles occupy 48 and 64 bytes respectively. `legacy38_implicit` reports XMM masks and the implicit EAX read for these operations, SHA256RNDS2 and the legacy blends, including the reserved clobbers of [ENCODEKEY128](https://www.felixcloutier.com/x86/encodekey128).

The [map tests](tests/map38.rs) exercise width changes, prefix collisions, FMA permutations, feature checks, partial input, invalid masks, PC-relative edits and tuple boundaries. A sweep of opcode and prefix combinations finds 1,351 ordinary form IDs including the AVX10 and ACE additions, 30 VEX tile forms and 68 promoted APX forms, with canonical re-encoding checked for each accepted combination. The iced comparison independently finds 1,262 distinct form IDs on 0F38 before the [separate AMX comparison](AMX.md). The combined decoder fixtures cover 1,277 IDs. These counts describe the implemented subset. The [optional LLVM MC comparison](tests/map38_inventory.rs) uses 2,854 cases across all three encodings. It compares bytes, then reassembles Intel and AT&T output separately. The [VEX and legacy extension tests](tests/vex38.rs) add 165 samples and [Key Locker and RAO-INT](tests/keylocker.rs) add 107, including APX encodings. Tested with LLVM MC 21.1 on PATH.

```sh
cargo test -p varcha-x86 --all-features --test map38_inventory --test vex38 --test keylocker -- --ignored --nocapture
```

## Immediate and register controls on map 0F3A

`Simd3a::build` accepts a prefix family, width in bits and explicit operands in Intel order. Use the wider vector width for lane insert/extract and VCVTPS2PH. Use 64 for MMX PALIGNR, the mask width for KSHIFTL/R, the GPR width for RORX and 8 for HRESET. The [typed selector](src/simd3a.rs) distinguishes ROUND from RNDSCALE, and MPSADBW from DBPSADBW, even when they share an opcode byte.

```rust
use varcha_core::Operand;
use varcha_x86::{DEFAULT, EvexOptions, Register, Simd3a, VectorEncoding, encode};

fn main() -> varcha_core::Result<()> {
    let options = EvexOptions { mask: 7, zeroing: true, ..Default::default() };
    let args = [Register::zmm(31)?.into(), Register::zmm(19)?.into(),
                Register::zmm(17)?.into(), Operand::Imm(0x96)];
    let i = Simd3a::Pternlogq.build(DEFAULT, VectorEncoding::Evex(options), 512, &args)?;
    let mut out = [0; 15];
    let n = encode(&i, 0, &mut out)?;
    assert_eq!(&out[..n], &[0x62, 0x23, 0xe5, 0xc7, 0x25, 0xf9, 0x96]);
    assert_eq!(i.effects.reads, 0b1111);
    Ok(())
}
```

[VPTERNLOG](https://www.felixcloutier.com/x86/vpternlogd:vpternlogq) uses the destination as a source even with zeroing. The explicit operand masks include the immediate control. PCMPxSTRx reads its explicit operands and writes CF, OF, SF and ZF while clearing AF and PF. The implicit result register stays outside these masks. HRESET records its reserved immediate without a data read and leaves implicit EAX and system state unmodeled.

The W1 explicit-length string compares retain the fork's `pcmpestri64` and `pcmpestrm64` names, with a leading `v` for VEX. LLVM MC 21.1 rejects those listing spellings. Use the form ID or the typed builder to preserve the 64-bit length selection.

`Fields.immediate` covers the one physical trailing byte. On [Intel /is4 forms](https://cdrdv2-public.intel.com/843847/253666-sdm-vol-2a-dec-24.pdf#page=106) the upper nibble names a register. The low nibble is ignored and canonicalizes to zero. On [AMD VPERMIL2](https://www.amd.com/content/dam/amd/en/documents/archived-tech-docs/programmer-references/43479.pdf#page=165) the low nibble is a fifth operand with values 0–15. VPERMIL2 and FMA4 choose W according to which source uses memory. With all registers, the builder chooses W0 for VPERMIL2 and W1 for FMA4. Use `exact` or `from_code` to preserve either register order. For PC-relative memory the displacement is relative to the end of the trailing byte.

Profile bits 26–37 are `PCLMULQDQ`, `VPCLMULQDQ`, `AES`, `SHA`, `GFNI`, `AVX512FP16`, `BMI2`, `FMA4`, `XOP`, `HRESET`, `SM3` and `MMX` in order. `DEFAULT` uses `ALL_FEATURES = 0x7e7fefffffffe3ff`. Previous masks 0x3ff, 0x03ffe3ff, 0x3fffffe3ff, 0xfffffffe3ff, 0x7fefffffffe3ff and 0x3c7fefffffffe3ff remain valid and retain their original features. MMX PALIGNR requires MMX and SSSE3. FMA4 and VPERMIL2 require AVX alongside FMA4 or XOP. VEX KSHIFT requires AVX512F, with additional BW or DQ flags depending on width. RORX requires BMI2.

The [VPCLMULQDQ feature table](https://www.felixcloutier.com/x86/pclmulqdq) distinguishes VEX.128, which requires PCLMULQDQ and AVX, from VEX.256, which requires VPCLMULQDQ and AVX. The fork lists only VPCLMULQDQ for VEX.256, so both comparison tools add that form's AVX requirement. AVX2 supplies AVX. EVEX requires VPCLMULQDQ and AVX512F, plus AVX512VL at 128 and 256 bits.

The [fixed vectors](tests/map3a.rs) exercise every input split, feature exclusions, edits, reserved combinations, capacity and field spans. With LLVM MC 21.1 on PATH, [the inventory](tests/map3a_inventory.rs) checks 1,443 cases across 366 form IDs, reassembling Intel and AT&T output separately. The [optional fork comparison](../../benchmarks/comparison/src/bin/check_map3a.rs) uses the [comparison workspace](../../benchmarks/README.md#reproduce). It verifies all 382 IDs across the fixtures and separately sweeps 9,790,464 prefix, opcode, addressing and control combinations. Both libraries accept 143,587 of those combinations covering 374 IDs. It compares operands, decorators, effects and three reconstruction paths. These counts apply to the pinned fork and sampled encodings.

```sh
cargo test -p varcha-x86 --all-features --test map3a_inventory -- --ignored --nocapture
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features map38-check --bin check_map3a
```

## Verification

Run the following from the workspace. The second command optionally reads the original fixture directory from [valeria-org/iced at eb021de2c](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder).

```sh
cargo test -p varcha-x86 --all-features
cargo run -p varcha-x86 --example check_memory --all-features -- ../iced/src/UnitTests/Intel/Decoder
```

The independent LLVM 21.1 vectors in [scalar.rs](tests/scalar.rs) check 23 scalar and 38 SIMD examples, including all their truncated prefixes. Additional checks exercise all 16 conditions, mode collisions, byte-register restrictions, edits, capacity, relocation and explicit CPU profiles. A deterministic 30,000-input consistency test rechecks accepted instructions, including the range failure path. The optional comparison checks all 21,628 MemoryTest rows for addressing, displacement spans and expected encoding. These cover 8,060 scalar ADD and 13,568 EVEX VPSCATTERDD examples. Neither comparison establishes full ISA coverage. For APX field assignments see [Intel APX revision 7, chapter 3](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf#page=24).


The additional [EVEX tests](tests/evex.rs) include 29 independent LLVM 21.1 EVEX encodings and three legacy/VEX scalar move encodings. They check high registers, masks, scaling boundaries, relocation across a trailing immediate, feature requirements, operand edits, reserved combinations, output atomicity and Intel/GAS text.

[Extended EVEX tests](tests/evex_extended.rs) exercise feature removal, VSIB index widths, invalid edits, masks, access dependencies and ignored rounding. LLVM 21.1 reassembles [602 further examples](tests/evex_inventory.rs) in both Intel and AT&T syntax and 16 prefetch examples in AT&T syntax. Its Intel parser rejects the documented prefetch spelling. A separate [map 0F comparison](tests/independent.rs) matches 3,949 canonical encodings including 20 APX KMOV examples and checks nine specific LLVM alternatives for VMOVD, VMOVQ, VPINSRW and VPEXTRW.

```sh
cargo test -p varcha-x86 --all-features --test fp16_inventory --test evex_inventory --test independent -- --include-ignored --nocapture
```

The [external map comparison](../../benchmarks/comparison/MAP38.md) checks register and memory fields, feature profiles, effects, reconstruction and negative encodings directly against the pinned Rust fork.

### Decoder comparison

From the same workspace and iced revision, run the read-only example against the six `DecoderTest{,Misc}{16,32,64}.txt` files. Append `--details` to list discrepant rows with source line numbers. No iced code or fixture data is required for a normal build.

```sh
cargo run -p varcha-x86 --example check_decoder --all-features -- ../iced/src/UnitTests/Intel/Decoder
```

The example checks consumed bytes, mnemonic, explicit operand count and kinds, registers, immediates, near targets and supplied constant offsets. It treats SAL/SHL and the PUSHF/POPF width spellings as aliases. It checks memory operand presence and scalar Float32 and Float64 widths. Addressing has its own comparison above. The checker starts with the generic feature union. The two NoMPFX options disable BMI1 or LZCNT respectively. The AMD option covers branch widths, far segment loads, CR8 aliases and short UD0. The checker combines repeated fields and semicolon lists, including historical map choices and relaxed validation on the same row. The [option inventory](../../benchmarks/comparison/OPTIONS.md) records all 34 combinations.

| Mode | Rows | Options skipped | Valid matched | Valid unsupported | Iced rounding differences | Invalid matched | Invalid unsupported | Error class differs | SM2 differences | MPX register differences |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 16 | 20,311 | 0 | 19,598 | 0 | 16 | 689 | 0 | 5 | 3 | 0 |
| 32 | 20,313 | 0 | 19,599 | 0 | 16 | 691 | 0 | 5 | 2 | 0 |
| 64 | 39,146 | 0 | 36,770 | 0 | 16 | 2,322 | 0 | 23 | 3 | 12 |
| Total | 79,770 | 0 | 75,967 | 0 | 48 | 3,702 | 0 | 33 | 8 | 12 |

Invalid rows use `STRICT_ENCODING` for like-for-like comparison. The default profile separately recognizes 381 invalid LOCK combinations, including 112 in each legacy mode and 157 in 64-bit mode. Each carries the invalid LOCK marker. Overall 3,642 negative rows yield a structural record, including 35 cases with invalid MOV segment fields. The checker separately counts eight [SM2 assignments](VENDOR.md) on rows the reference calls invalid. The [results](../../benchmarks/comparison/REMAINING.md) include 2,724 positive readings with `NoInvalidCheck`. Of those, 2,720 preserve unavailable shapes and four are enabled TR3 transfers.

All 1,034 eligible valid x87 and WAIT rows match, with 260 in each legacy mode and 514 in long mode. The comparison checks the stack register indices, memory widths and address components, plus canonical bytes when encoding is enabled. Ten positive examples require the `OldFpu` option.

Append `--x87-effects` to check the sibling [instruction-info files](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/InstructionInfo). All 178 eligible x87 and WAIT rows match, including 8 in 16-bit mode, 9 in 32-bit mode and 161 in 64-bit mode. The 12 Cyrix cases are checked in the [separate dialect tests](tests/cyrix.rs). The comparison decodes fused waiting forms as two instructions and checks explicit accesses, RFLAGS masks and TOP movement. A conditional destination write counts as a read of the previous value for the merge. [FFREE](https://www.felixcloutier.com/x86/ffree) and FFREEP change tag state without reading or writing register data. Only FFREEP also pops. The [separate condition check](INSTRUCTION-INFO.md#x87-status-word-conditions) compares C0–C3 against both iced and XED.

The checker decodes all 37,990 EVEX examples, including 985 structural readings. It matches 37,942 and reports 48 rounding differences. The field checks cover decorators, memory base and index, scale, byte displacement and memory width. Encodable EVEX, 0F38 and 0F3A cases also exercise `from_code` reconstruction and canonical bytes using any supplied `enc=` override. Unavailable records are checked for strict rejection and a non-writing encoding failure.

| EVEX map | 16-bit | 32-bit | 64-bit | Total | Matched fields |
|---|---:|---:|---:|---:|---:|
| 0F | 4,036 | 4,036 | 4,749 | 12,821 | 12,773 |
| 0F38 | 4,863 | 4,863 | 5,977 | 15,703 | 15,703 |
| 0F3A | 1,296 | 1,296 | 1,587 | 4,179 | 4,179 |
| 5 | 809 | 809 | 950 | 2,568 | 2,568 |
| 6 | 843 | 843 | 1,033 | 2,719 | 2,719 |
| Total | 11,847 | 11,847 | 14,296 | 37,990 | 37,942 |

Append `--evex0f-effects` to check the 1,932 EVEX 0F instruction-info examples. All match, with one 16-bit, 109 32-bit and 1,822 64-bit rows. Append `--fp16-effects` to check the 331 map 5 and 307 map 6 instruction-info examples. All 638 match.

The 0F3A matches include 6,448 ordinary examples and 96 structural records. These comprise 332 legacy, 2,033 VEX and 4,179 EVEX rows. The [strict comparison](../../benchmarks/comparison/src/bin/check_map3a.rs) rejects all 96 invalid encodings. Append `--map3a-effects` to check explicit operand accesses, RFLAGS and features against the instruction-info corpus. All 971 eligible records match, with 16 in 32-bit mode and 955 in 64-bit mode.

The 20,970 matches for 0F38 comprise 931 legacy, 4,336 VEX and 15,703 EVEX rows. Each legacy mode contributes 188, 1,038 and 4,863. Long mode contributes 555, 2,260 and 5,977. Append `--map38-effects` to compare explicit reads and writes, RFLAGS and feature requirements with the sibling instruction-info records. This additional check matches 6, 25 and 3,155 records in 16-, 32- and 64-bit modes. These totals include 30 ordinary and 63 relaxed VEX AMX decoder and 18 instruction-info cases.

Append `--simd0f-effects` to check 307 additional map 0F instruction-info examples. The [SIMD 0F comparison](SIMD0F.md) documents one disagreement on the destination of immediate INSERTQ.

The `--system-effects`, `--fixed01-effects` and `--state-effects` checks cover 214, 165 and 72 instruction-info cases respectively. See [the system guide](SYSTEM.md) for the corresponding LLVM and privilege checks. [Fixed 0F 01](FIXED01.md) records four differences in flow classification.

All positive rows decoded. The 33 strict error-class differences comprise 12 [historical x87 selectors](X87-HISTORICAL.md), six STOREALL and CL1INVMB cases, two long-mode LAHF and SAHF cases, and 13 impossible MOV lengths. The [trailing-byte check](../../benchmarks/comparison/TRUNCATION.md) enumerates 8,448 suffixes across these rows.

Additional LLVM MC checks include 624 string, 158 primary and 195 [segment](tests/segments.rs) assemblies. The AT&T segment stack cases use explicit widths. LLVM MC 21.1's Intel parser infers a 16-bit stack operand from a bare segment register even in 32- and 64-bit modes, so only the 16-bit default stack forms enter the Intel segment comparison. [MMX](MMX.md) and [mask forms](../../benchmarks/comparison/MAP38.md#vex-0f-mask-instructions) have separate sweeps.

Regression tests cover REX.W precedence over 66h on PUSH, legacy ARPL and LES/LDS opcode collisions, and [operand-size-dependent branch target wrapping](https://intel.github.io/SDM/instruction/JMP.html). On a legacy short branch, `REL_IP_OVERRIDE` records the operand-size override independently of the address-size bit controlling the count register. Promotion preserves the target width.

### Why 48 integer-to-double conversions differ from iced

The [W0 VCVTDQ2PD conversion](https://www.felixcloutier.com/x86/cvtdq2pd) from signed 32-bit integers to double precision is exact. For a register source with EVEX.b set, [Intel XED at 65b44abb](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/avx512f/avx512-foundation-isa.xed.txt#L709-L725) fixes vector length at 512 bits and ignores the rounding and SAE bits. Varcha follows that interpretation. The four encoded LL values all select a ZMM destination and YMM source with no active rounding decorator. A memory source still uses EVEX.b for broadcast. The W1 [VCVTQQ2PD](https://www.felixcloutier.com/x86/vcvtqq2pd) register form permits embedded rounding.

For VCVTDQ2PD, the iced fixtures report four active rounding modes in each of the [16-bit](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/DecoderTest16.txt#L10877-L10880), [32-bit](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/DecoderTest32.txt#L10879-L10882) and [64-bit](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/DecoderTest64.txt#L17860-L17863) listings.

The same ignored rounding rule applies to W0 [VCVTUDQ2PD](https://www.felixcloutier.com/x86/vcvtudq2pd), [VCVTSI2SD](https://www.felixcloutier.com/x86/cvtsi2sd) and [VCVTUSI2SD](https://www.felixcloutier.com/x86/vcvtusi2sd). These four operations contribute 12 rows each to `valid_iced_rc_difference`. The comparison checks length, operands, masks, zeroing and the absence of an active rounding mode. The original bytes remain available for exact replay. With encoding enabled the comparison also checks that canonical encoding clears EVEX.b and uses LL=10₂ for packed forms or LL=00₂ for scalar forms, that the normalized result decodes identically, and that an explicit rounding edit fails without writing output.


### Why the 13 incomplete MOV cases return Invalid

The [stream contract](../../CONTRACT.md#stream-and-identity) allows the caller to retry a partial operand with more input. The [Intel instruction-length limit](https://cdrdv2-public.intel.com/843847/253666-sdm-vol-2a-dec-24.pdf#page=50) is 15 bytes. At each of these [fixture positions](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder/DecoderTestMisc64.txt#L22-L64) the opcode and operand size are already known. The fixed immediate cannot fit, regardless of which bytes arrive next. Varcha reports `Invalid` for both partial and final streams. This choice avoids asking the caller to buffer an impossible instruction.

| Fixture lines | Leading 26h prefixes | Remaining header | Immediate bytes supplied | Required length |
|---|---:|---|---|---:|
| 22 | 12 | 66 B8 | 0 of 2 | 16 |
| 29–31 | 11 | B8 | 2, 1 or 0 of 4 | 16 |
| 37 | 13 | B8 | 0 of 4 | 18 |
| 48–54 | 6 | 48 B8 | 6 through 0 of 8 | 16 |
| 64 | 12 | 48 B8 | 0 of 8 | 22 |

The [iced decoder prioritizes NoMoreBytes](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder.rs#L1254-L1262) and [clears it once 15 input bytes are available](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/decoder.rs#L1449-L1455). All 13 differences remain visible under `invalid_wrong_error`. The [regression test](tests/scalar.rs) checks those partial buffers and their overlong completions. It also removes just enough redundant prefixes to make each completed MOV exactly 15 bytes. Those controls return `NeedMore` on partial input, `Truncated` on an incomplete final input and a valid MOV when completed.


## Benchmarks

On `rustbox` (`c7c688c`, 20 December 2026, P-core 3 `nice -20`), **Gates C1–C4 and C6 Pass** across all 18 streams: `inst-next` `3.13–9.83` ns/insn (`0.725–0.897×` iced median, max run `0.919×`), `scan_lengths` `2.07–3.83` ns/insn (`≤ 0.716×` iced), `format-fast-bytes` `3.4–8.3` ns/insn (`0.40–0.54×` iced), and `va_x86_decode` C batch `0.815–1.035×` Rust `inst` (`0.33–0.50×` Zydis 5.0.0 visible operands). Editable `full` (`x86::decode` / `Decoder::try_decode`) was sped up 34–50% across all 18 streams on 23 December 2026 (`47.68–61.85` ns on P-core 3 at load `110`). See [benchmarks/inst/README.md](../../benchmarks/inst/README.md#current-standing-on-rustbox), [benchmarks/X86.md](../../benchmarks/X86.md#current-standing-on-rustbox), [benchmarks/c4/README.md](../../benchmarks/c4/README.md#current-standing-on-rustbox), [benchmarks/zydis/README.md](../../benchmarks/zydis/README.md#current-standing-on-rustbox-gates-c4-and-c6) and [benchmarks/README.md](../../benchmarks/README.md).
