# Processor generations before CPUID

Every x86 form has the processor generation that introduced it. A profile can name an earlier processor, from the 8086 to the later 80486 that added CPUID. Forms that a later generation introduced are then reported as unavailable. The [rules](src/generation.rs) are handwritten from the Intel manuals below and compared with iced's per-code `CpuidFeature` values for every form ID of the 16- and 32-bit dialect profiles.

* Default decoding recognizes a later form structurally, with the same length, operands and form ID. `available` is false.
* Strict decoding (`STRICT_ENCODING`) returns `Error::Invalid` for it.
* The encoder and the checked constructors return `Error::Profile`, as for any other unavailable form.
* `op_info`, `forms` and `representative` ignore the generation, as they ignore CPU features.

Profiles without generation bits, including every existing preset and processor record, are unchanged.

## Generations and profile bits

The six bits of `Profile::extensions_2` form a ceiling. Each one excludes the forms of one generation and requires every later bit. `Generation::profile_bits` returns the mask for a ceiling. `check_profile` rejects a mask that is not a ceiling, any generation bit in long mode, a ceiling below the 80386 in 32-bit mode, and the [early 8086 rules](EARLY.md) with a ceiling of the 80186 or later.

| Bit | Rust constant | Name | Generation excluded | Introduced forms |
|---:|---|---|---|---|
| 11 | `NO_80186` | `no-80186` | `I80186` | PUSHA, POPA, BOUND, PUSH immediate, IMUL immediate, INS, OUTS, shifts and rotates by an immediate count, ENTER and LEAVE |
| 12 | `NO_80286` | `no-80286` | `I80286` | SLDT, STR, LLDT, LTR, VERR, VERW, SGDT, SIDT, LGDT, LIDT, SMSW, LMSW, LAR, LSL, CLTS, ARPL, UD0, UD1, UD2, FSETPM, FNSTSW AX |
| 13 | `NO_80386` | `no-80386` | `I80386` | 32-bit operand and address sizes, the 66h, 67h, 64h and 65h prefixes, FS and GS, MOV to and from CR, DR and TR, long Jcc, SETcc, BT, BTS, BTR, BTC, BSF, BSR, SHLD, SHRD, IMUL r, r/m, LSS, LFS, LGS, MOVZX, MOVSX, INT1, RSM, JECXZ, the 80387 additions |
| 14 | `NO_80486` | `no-80486` | `I80486` | BSWAP, XADD, CMPXCHG, INVD, WBINVD, INVLPG |
| 15 | `NO_CPUID` | `no-cpuid` | `Cpuid` | CPUID |
| 16 | `NO_CPUID_FEATURES` | `no-cpuid-features` | `Feature` | Every form whose availability CPUID reports, whatever the other profile words say |

`Feature` is the step to CPUID-reported features. Without `NO_CPUID_FEATURES` the CPUID feature words of the profile decide availability as before. The 80387 additions are FUCOM, FUCOMP, FUCOMPP, FPREM1, FSIN, FCOS, FSINCOS and the 28- and 108-byte environment and state layouts.

```rust
use varcha_core::{Profile, Target};
use varcha_x86::*;

let p286 = Profile::new(Target::X86, 16).with_extensions_2(Generation::I80286.profile_bits());
let (sldt, _) = decode_fields(p286, &[0x0f, 0x00, 0xc0], 0, true).unwrap();
assert!(sldt.available);
let (movzx, _) = decode_fields(p286, &[0x0f, 0xb6, 0xc0], 0, true).unwrap();
assert_eq!(generation(&movzx), Some(Generation::I80386));
assert!(!movzx.available);
let strict = p286.with_options(STRICT_ENCODING);
assert_eq!(decode_fields(strict, &[0x0f, 0xb6, 0xc0], 0, true).map(|_| ()), Err(varcha_core::Error::Invalid));
```

`generation(&instruction)` classifies a decoded or constructed instruction. `form_generation(profile, code)` classifies a form ID with the native address size. `profile_generation(profile)` returns the ceiling. A long-mode instruction is `Feature`, since CPUID reports long mode.

The generation of an instruction is the latest of its form, its operand size and the following:

* In 16-bit code a 66h, 67h, 64h or 65h prefix, including a redundant one, needs the 80386. The 8086 reads these bytes as conditional jumps under `EARLY_JCC`. The 80186 and 80286 raise #UD.
* FS and GS, as a segment override or a register operand, need the 80386.
* JCXZ and LOOP with ECX, and short branches that update EIP, are 80386 forms. In 32-bit code this applies by default, as iced's `_32` codes record.
* A move to or from CR4 is `Feature`. [CR4 is undefined before the Pentium](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=4103) and the 80486 raises #UD for it.

## Named models

`GENERATION_MODELS` lists eight models. `generation_model(name)?.profile(mode)?` selects one. The CPUID feature words are clear and F3 90 and F3 0F 09 keep their repeated NOP and WBINVD readings (`NO_PAUSE`, `NO_WBNOINVD`). The 80386 and 80486 models add the test register moves (`MOV_TR`). The 8086 and 8088 models add the seven [early decoding rules](EARLY.md), so POP CS, the Jcc and return aliases and the F1 LOCK alias keep their 8086 meaning. Each model assumes the coprocessor of its generation, the 8087, 80287, 80387 or the 486's integrated unit. Add `NO_X87` for a system without one.

| Model | Generation | Modes | `extensions_2` |
|---|---|---|---|
| `intel-8086`, `intel-8088` | `I8086` | 16 | all six bits, `EARLY_16` |
| `intel-80186`, `intel-80188` | `I80186` | 16 | `NO_80286` and later |
| `intel-80286` | `I80286` | 16 | `NO_80386` and later |
| `intel-80386` | `I80386` | 16, 32 | `NO_80486`, `NO_CPUID`, `NO_CPUID_FEATURES` |
| `intel-80486` | `I80486` | 16, 32 | `NO_CPUID`, `NO_CPUID_FEATURES` |
| `intel-80486-cpuid` | `Cpuid` | 16, 32 | `NO_CPUID_FEATURES` |

The facade names the bits in `profile_extensions_2`. C, C++ and Python select them by name like any other feature. The `Generation` query and the named models are Rust only.

## Evidence

| Generation | Primary reference | Independent reference |
|---|---|---|
| 8086 | The 8086 primary map and the 8087 set, including FENI, FDISI, SALC and the 82h aliases | iced `INTEL8086`, `INTEL8086_ONLY` (POP CS) and `FPU` |
| 80186 | The 80186 and 80188 additions listed above | iced `INTEL186`. The [SDM's real-address mode summary](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=4077) lists them among instructions added after the 8086. |
| 80286 | Protected-mode system instructions, FSETPM and FNSTSW AX | iced `INTEL286`, `INTEL286_ONLY` and `FPU287`. The [SDM's compatibility chapter](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=4116) names FSETPM as an 80287 instruction. |
| 80386 | [SDM 25.13.1, instructions added in the Intel386](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=4106), [80387 additions](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=4114), [FS and GS](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=79), [operand- and address-size prefixes](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=4094) | iced `INTEL386`, `INTEL386_ONLY`, `INTEL386_A0_ONLY`, `FPU387`, `FPU387SL_ONLY`, `UMOV`, `MOV_TR` and `SMM` |
| 80486 | [SDM 25.13.1, instructions added in the Intel486](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=4105) | iced `INTEL486` and `INTEL486_A_ONLY` |
| CPUID | [SDM Table 25-1, note 2](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=4105): CPUID in later models of the Intel486 | iced `CPUID` |
| Feature | SDM Table 25-1 and the CPUID feature pages | Every other iced value |

The iced values come from the [pinned fork's `CpuidFeature`](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/enums.rs#L1844). iced's own descriptions place RSM in "some 386s", UMOV in the 80386 and Intel486, and MOV to or from TR in the 80386. Historical encodings keep their dialect switch and take the generation that had them: STOREALL and LOADALL on the 80286, LOADALL, XBTS, IBTS and UMOV on the 80386, CMPXCHG at 0F A6/A7 on the 80486, FRSTPM on the 80287XL, FNSTDW and FNSTSG on the 80387SL. JMPE, ALTINST, CL1INVMB, PCOMMIT, RDUDBG and WRUDBG are `Feature`. Cyrix, PadLock, 3DNow!, MPX and Knights Corner forms are also `Feature`: every implementation cited in [CYRIX.md](CYRIX.md), [VENDOR.md](VENDOR.md), [MPX.md](MPX.md) and [KNC.md](KNC.md) reports CPUID.

## Forms per generation

The generic profile and the union over the eleven dialect profiles of [OPINFO.md](OPINFO.md#every-form-encodes-and-decodes-back). In 32-bit code short branches, JECXZ and LOOP move to the 80386. A model excludes every later row. For example, the 80286 model reports 4,175 of the 4,598 16-bit forms as unavailable.

| Generation | 16-bit generic | 16-bit union | 32-bit generic | 32-bit union |
|---|---:|---:|---:|---:|
| 8086 | 368 | 369 | 348 | 348 |
| 80186 | 29 | 29 | 29 | 29 |
| 80286 | 22 | 25 | 22 | 25 |
| 80386 | 278 | 289 | 298 | 309 |
| 80486 | 12 | 15 | 12 | 15 |
| CPUID | 1 | 1 | 1 | 1 |
| Feature | 3,788 | 3,870 | 3,788 | 3,870 |
| Total | 4,498 | 4,598 | 4,498 | 4,597 |

The union adds POP CS (8086), AMD's UD0 without ModRM, STOREALL and LOADALL (80286), XBTS, IBTS, UMOV and LOADALL (80386), the early CMPXCHG (80486) and 82 dialect `Feature` forms.

## Comparison with iced

[check_generations](../../benchmarks/comparison/src/bin/check_generations.rs) builds every form of the 16- and 32-bit dialect profiles as a register and a memory representative, encodes it and decodes it with both libraries. Varcha's `generation` of the decoded instruction must equal the latest generation among iced's features, or fall into a category of the [reviewed ledger](GENERATIONS.psv) with exactly the recorded count. iced never decodes POP CS. Its `Popw_CS` code supplies the comparison.

| Mode | Forms | Representatives | Same generation | Reviewed |
|---:|---:|---:|---:|---:|
| 16 | 4,598 | 8,127 | 7,242 | 885 |
| 32 | 4,597 | 8,126 | 7,242 | 884 |

| Generation | 16-bit agreements | 32-bit agreements |
|---|---:|---:|
| 8086 | 501 | 480 |
| 80186 | 47 | 47 |
| 80286 | 38 | 38 |
| 80386 | 442 | 463 |
| 80486 | 24 | 24 |
| CPUID | 1 | 1 |
| Feature | 6,189 | 6,189 |

| Category | 16 / 32 | Reason |
|---|---:|---|
| `no-iced-code` | 880 / 880 | AVX10.2, AVX10.3, ACE and Zhaoxin SM2 postdate the fork. All are `Feature` in Varcha. |
| `iced-fucom-8087` | 2 / 2 | The SDM says FUCOM, FUCOMP and FUCOMPP do not exist on the 16-bit coprocessors. iced gives FUCOMPP alone `FPU387`. |
| `amd-alternate-cr8` | 2 / 2 | F0 0F 20/22 selects CR8 only under CPUID.80000001H:ECX[4]. iced keeps `INTEL386`. |
| `operand-size-nop` | 1 / 0 | 66 90 in 16-bit code needs the 66h prefix. iced keeps NOP at the 8086. |

UD0, UD1 and UD2 follow iced at the 80286, since any undefined 0F opcode raises #UD from the 80286 on. SDM Table 25-1 lists UD2 under the Pentium Pro as a documented opcode.

## Tests

[The tests](tests/generations.rs) decode every representative of the generic 16- and 32-bit profiles and a set of dialect forms under each admissible ceiling. They require the same structural decode, availability exactly when the generation is admitted, the same answer from the compact decoder and the summary, `Error::Invalid` from strict decoding and `Error::Profile` from the encoder for every later form. Separate tests cover the prefixes, segments and branch widths of the 80386, the profile checks, the named models and the examples of the ledger. No instruction is executed.

```sh
cargo test --frozen -p varcha-x86 --all-features --test generations
cargo run --offline --release --manifest-path benchmarks/comparison/Cargo.toml --features generation-check --bin check_generations
```

## Limits

* A ceiling has no lower bound. Forms that later processors withdrew, such as LOADALL or the test register moves, stay under their dialect switches. FENI and FDISI remain available, since later coprocessors execute them as no-ops.
* The coprocessor follows the processor generation. An 80386 with an 80287 is not modeled.
* Every test register move is an 80386 form. The 80486's cache test registers TR3–TR5 are not told apart from TR6 and TR7.
* RSM needs the SMM extension bit as well. The models leave it clear, as on the base 80386 and 80486.
* Cyrix and other vendor forms are `Feature`. Cyrix's 486-class parts without CPUID are not modeled.
* After the CPUID step the profile words decide availability. They treat SSE, SSE2, RDTSC, UD2 and multi-byte NOPs as baseline, so a Pentium or P6 cannot be described exactly.
