# 3DNow!, PadLock and Zhaoxin GMI

## Decoding and building

The generic x86 presets recognize the full set below. A manual profile can select independent capabilities using `Profile::with_extensions`. Missing capabilities keep an instruction visible with `available == false`. The checked encoder refuses unavailable forms. Replay retains the original byte sequence, including ignored selector bits.

| Extension name | Operations |
|---|---|
| `3dnow` | 19 original trailing opcodes and FEMMS |
| `3dnowext` | PI2FW, PF2IW, PFNACC, PFPNACC, PSWAPD |
| `cyrix-3dnow` | PFRCPV and PFRSQRTV in 16- and 32-bit modes |
| `padlock-rng`, `padlock-rng2` | XSTORE and XRNG2 respectively |
| `padlock-ace`, `padlock-ace2` | XCRYPT in ECB, CBC, CFB and OFB modes, with a separate bit for CTR |
| `padlock-phe`, `padlock-phe2` | XSHA1 and XSHA256, then XSHA384 and XSHA512 |
| `padlock-pmm`, `padlock-pmm2` | MONTMUL, then MONTMUL2 and XMODEXP |
| `gmi-sm2`, `padlock-gmi` | SM2, then SM3 and SM4 |

The [AMD 3DNow! manual](https://www.amd.com/content/dam/amd/en/documents/archived-tech-docs/programmer-references/21928.pdf) describes the trailing selector after ModRM and any SIB and displacement. [D3NowOp](src/d3now.rs) exposes the assigned selectors. The memory operand spans 64 bits. The PC base includes the selector. `Fields.immediate` stays empty because the selector belongs to the opcode. Unassigned selectors produce an unavailable `3dnow` record containing the selector value and an invalid-operand diagnostic. Strict mode rejects them.

`D3NowOp::Pfadd.build(p, &[dst, src])` takes an MM destination and an MM or memory source. Use `Register::mm(0)` through `Register::mm(7)` for these registers. `Mnemonic::named` accepts all 26 operations, FEMMS and all 17 [PadLock and GMI operations](src/padlock.rs). `PadLockOp::build` supplies mandatory prefixes. For XSTORE, use no repeat modifier for one operation, or `HINT_F3` for REP. The mnemonic selector uses `Modifiers::REP`. The address-size override selects different implicit address registers. Original MONTMUL requires a 32-bit address in Varcha. A [KX-6580 report](https://github.com/zyantific/zydis/issues/279) supports 67h in long mode, while the Zhaoxin manual lists compatibility and 32-bit protected mode. Bitness alone cannot distinguish every execution environment.

## Processor evidence

`PadLockModel::Via.features(edx)` and `PadLockModel::Zhaoxin.features(edx)` interpret the supplied vendor CPUID leaf C0000001H. The caller establishes the vendor and leaf availability. The result separates `present` from `enabled` and contains masks for these families only. Merge the desired mask with any unrelated extension bits. On VIA, ACE2 has a separate CPUID pair. Zhaoxin documents all five XCRYPT modes under ACE. Other execution state, including CR4, remains outside this check.

The [VIA PadLock Programming Guide 1.66](https://kib.kiev.ua/x86docs/VIA/rng-r1.66.pdf#page=6), [Zhaoxin Padlock reference](https://kib.kiev.ua/x86docs/Zhaoxin/padlock%20instruction%20set%20reference-4.pdf) and [Zhaoxin GMI reference](https://kib.kiev.ua/x86docs/Zhaoxin/ZX_GMI_Reference-4.pdf) supply the processor rules. The same bytes have been described differently in older references.

| Bytes | Current interpretation | Pinned iced fixture |
|---|---|---|
| `F2 0F A6 C0` | SM2, mandatory F2 | Invalid MONTMUL |
| `F3 0F A6 D8` | XSHA384 | XSHA512_ALT |
| `F3 0F A6 E8` | SM3 | CCS_HASH |
| `F3 0F A6 F0`, `F3 0F A6 F8` | MONTMUL2, XMODEXP | Two undocumented selectors |
| `F3 0F A7 F0` | SM4 | CCS_ENCRYPT |
| `F3 0F A7 F8` | XRNG2 | XSTORE_ALT |

The checker compares each older spelling to its exact selector. It reports four negative SM2 rows separately, including one with a redundant prefix. F2 XSTORE and ignored low three bits on the older register encodings are supported by the KX-6580 observations. Varcha retains F2 XSTORE as `UnspecifiedF2` and models possible counter use. The documented F2 SM2 assignment is limited to the exact C0 byte. Memory ModRM encodings in these two maps have other historical interpretations and remain unsupported.

## Implicit operands

`padlock_info` reports the union of possible register and memory accesses from the two manuals. `padlock_info_for` narrows this to one source. The model describes nominal data flow, independently of the active feature mask. Missing evidence or an invalid encoding yields no access set. Bit positions 0 through 7 name the A, C, D, B, SP, BP, SI and DI register families, with memory masks naming the corresponding pointer register. They do not describe byte counts, pointer-table contents or the exact runtime path.

* The [VIA discussion of CBC and CFB](https://kib.kiev.ua/x86docs/VIA/rng-r1.66.pdf#page=18) describes changes to the IV pointer on encryption and to its pointee on decryption. Zhaoxin documents in-place IV updates. Both paths contribute to the default union.
* Zhaoxin documents changes to the upper bits of the RNG control register. XRNG2 also reads an accumulator control argument. MONTMUL can use scratch space inside the context. SM4 can update the IV through the D register.
* SM2 uses the union of the suboperations selected by its runtime control word. Verification consumes a signature and other operations can write through the same pointer. Scratch space is modeled conservatively.

The C ABI exposes `va_x86_mm`, `va_x86_d3now_query`, `va_x86_padlock_features` and `va_x86_padlock_query_for`. C++ wraps these on `varcha::x86` and `instruction`. In Python use `x86_mm`, `Instruction.x86_d3now_info()`, `X86PadLockModel.VIA.features(edx)` and `Instruction.x86_padlock_info(model)`.

## Checks

The [second inventory](FAMILIES.md) covers all 25 3DNow! and 48 PadLock and GMI codes in iced, the Varcha forms in the other direction and the XED 3DNOW and VIA_PADLOCK witnesses. 3DNow! agrees throughout. PadLock differs only in six operation names, iced's MONTMUL address sizes and SM2, which iced lacks.

```sh
cargo test --frozen -p varcha-x86 --all-features --test vendor -- --include-ignored --nocapture
cargo run --frozen -p varcha-x86 --all-features --example check_decoder -- ../iced/src/UnitTests/Intel/Decoder --vendor-effects
```

The [vendor tests](tests/vendor.rs) cover all 256 trailing selector bytes in all three modes and 2,304 PadLock prefix, selector and address-size combinations. LLVM MC 21.1.0 reassembled 175 cases in Intel and AT&T syntax. The [external effects comparison](examples/check_decoder/vendor.rs) covers 53 3DNow! and FEMMS records, 87 PadLock records including 39 documented mask differences, 12 newly identified operations in the old undocumented group, and three invalid MONTMUL inputs. These checks do not execute the decoded instructions.
