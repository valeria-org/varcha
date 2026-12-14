# Per-form metadata

`op_info` describes one form ID in the style of iced's `OpCodeInfo`: encoding space, opcode map, mandatory prefix, opcode byte, ModRM extensions, W, L, operand and address size, operand kinds, memory and broadcast widths, CPUID requirements, valid modes and prefix and decorator properties. It also renders the opcode and instruction notation, for example `EVEX.512.66.0F38.W0 50 /r` and `VPDPBUSD zmm1 {k1}{z}, zmm2, zmm3/m512/m32bcst`. `forms` enumerates every form ID of a profile. The API needs the `encode` feature and is re-exported by the facade as `varcha::x86`.

```rust
pub fn forms(p: Profile) -> Forms;                       // Iterator<Item = u32>
pub fn op_info(p: Profile, code: u32) -> Result<OpInfo>;
pub fn op_info_for(i: &Instruction<'_>) -> Result<OpInfo>;
pub fn representative(p: Profile, code: u32, shape: OperandShape) -> Result<Instruction<'static>>;

impl OpInfo {
    pub fn operands(&self) -> &[OperandKind];
    pub fn cpuid(&self) -> Option<cpuid::Requirements>;
    pub const fn op_code_string(&self) -> OpCodeString<'_>;        // Display
    pub const fn instruction_string(&self) -> InstructionString<'_>; // Display
    pub const fn mode16(&self) -> bool; // also mode32, mode64
    pub const fn representative(&self) -> &Instruction<'static>;
}
```

The public fields are `code`, `mnemonic`, `mode`, `encoding` (`Encoding`), `map` (`OpcodeMap`), `prefix` (`MandatoryPrefix`), `opcode`, `group`, `rm_group`, `modrm`, `operand_size`, `address_size`, `w` (`WBit`), `l` (`VectorLength`), `operands`, `operand_count`, `memory_bits`, `broadcast_bits`, `modes` and `flags` (`OpFlags`). An `OperandKind` is a `Register(RegisterClass, Field)`, `RegisterOrMemory`, `Memory`, `VectorMemory`, `IndexedMemory`, `Offset`, `Fixed`, `ImplicitMemory`, `Immediate`, `SignExtended`, `One`, `Relative`, `FarPointer` or `Absolute`. `OpFlags` covers LOCK, XACQUIRE, XRELEASE, REP, REPNE, BND, broadcast, rounding, SAE, masking, a required mask, zeroing, CPL 0 and the APX NDD, NF and ZU variants.

```rust
use varcha_core::State;
use varcha_x86::*;

fn example() -> Result<(), varcha_core::Error> {
    let bytes = [0x62, 0xf2, 0x7d, 0x48, 0x50, 0xc1];
    let (i, _) = decode(DEFAULT, &bytes, 0, State::default(), true)?;
    let info = op_info_for(&i)?;
    assert_eq!(info.op_code_string().to_string(), "EVEX.512.66.0F38.W0 50 /r");
    assert!(info.flags.contains(OpFlags::BROADCAST | OpFlags::ZEROING));
    Ok(())
}
```

## How the record is derived

Nothing is tabulated. A query resolves the form's own recipe, builds a representative through the checked constructor (`from_code`) and encodes it. The emitted bytes and the decoder's field map give the prefixes, the map, the opcode and ModRM. Single-field variants of those bytes are decoded again to learn what selects the form. W or L is *ignored* when flipping it yields the same ID. 66h is an operand size when removing or adding it selects another width of the same operation, and a mandatory prefix otherwise. 67h selects an address size when it selects another ID or the recipe names depend on it, as for JCXZ. A ModRM.reg value is an opcode extension unless the reader ignores it. Operand kinds come from the recipe's slots and the representative's register classes. Flags come from rebuilding the representative with LOCK, a hint prefix, a writemask, zeroing, broadcast, rounding or the MVEX controls. CPUID uses [`cpuid::requirements`](CPUID-VECTOR.md) on the representative. A form is valid in a mode if the same ID builds there.

Queries ignore the CPU features of the profile and keep its dialect switches. MPX, Knights Corner, the Cyrix and historical extensions, early 8086 rules, forced reserved NOPs, the AMD alternatives and the old hint interpretations select different forms. `op_info_for` uses the instruction's 67h, short-branch width and operand shape. VBROADCASTSS shows why the shape matters: its register source needs AVX2, its memory source AVX. The query performs a few dozen constructions and decodes. It is not part of the decoding path.

## Every form encodes and decodes back

`forms(p)` walks every opcode key, group, width, sub-operation and APX selector and keeps the recipes that the profile recognizes and the constructor builds. The [unit test](src/opinfo/tests.rs) repeats the walk for eleven dialect profiles. For each form it builds the register shape and the memory shape where they exist, encodes at address zero, checks `encode_fields`, decodes and requires the same ID, modifiers, mnemonic and operands with the instruction available. Outside the Knights Corner dialect the encoding must also be canonical: removing any legacy prefix or REX byte must change the decoded instruction, and C4 appears only where C5 cannot express the prefix. The walk takes about a second per profile in an optimized build.

| Mode | Default profile | Union over dialects | Register shapes | Memory shapes | Round-trip failures |
|---|---:|---:|---:|---:|---:|
| 16 | 4,498 | 4,598 | 4,213 | 3,914 | 0 |
| 32 | 4,498 | 4,597 | 4,212 | 3,914 | 0 |
| 64 | 7,862 | 8,222 | 7,473 | 7,019 | 0 |

The walk found two encoder-only IDs. Validation now rejects the long-mode LOCK form of MOV CR8, which the reader gives the REX.R form ID. The other, PAUSE with REX2, was rejected while the reader returned `Unsupported` for `F3 REX2 90`. The reader now decodes that input as PAUSE with ID 0x106390, as XED does (see [the PAUSE rule](README.md#legacy-selections-and-branches)), and the ID encodes and decodes back.

Every form ID in the [XED witness inventory](XED-INVENTORY.md) has a representative except two that only exist structurally. In 16- and 32-bit code these are MONTMUL with 16-bit addressing, which Varcha keeps at 32-bit addressing as documented in [VENDOR.md](VENDOR.md), and RMPQUERY, which is a long-mode instruction. The comparison checked 4,485, 4,485 and 6,578 witnessed IDs in the three modes. Varcha additionally builds 115, 114 and 1,644 forms XED does not witness, mostly REX2, APX and dialect forms.

## Comparison with iced

The [optional client](../../benchmarks/comparison/src/bin/check_opinfo.rs) reads the pinned [iced decoder fixtures](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Decoder) as data. For each of the 97,655 positive rows it decodes the bytes with iced to obtain the `Code` and with Varcha under the same options to obtain the form. It compares iced's `OpCodeInfo` with `op_info_for` of the Varcha instruction for each distinct mode, `Code` and form ID. CPUID features are translated to leaf, subleaf, register and bit from the Intel SDM and AMD APM in the client itself.

```powershell
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features opinfo-check --bin check_opinfo -- ../iced/src/UnitTests/Intel/Decoder
```

Add `--details` to print one tab-separated line per difference with both notations. The client asserts the totals and the reviewed counts below.

| Result | Count |
|---|---:|
| iced codes with a positive row | 4,915 of 4,936 |
| Mode, code and form pairs | 13,176 |
| Identical in every compared field | 12,369 |
| With reviewed differences only | 804 |
| Without metadata (MONTMUL with 16-bit or 64-bit addressing, structural only) | 3 |
| Identical opcode strings | 12,558 |
| Identical instruction strings | 10,953 |

The 21 codes without a row are INVALID, the four data directives, Zero_bytes, POP CS, which Varcha decodes only in the [early 16-bit dialect](EARLY.md), and the 14 WAIT-prefixed x87 aliases, which Varcha represents as two instructions. Encoding, map, opcode bytes, ModRM group, W, address size, broadcast, masking, zeroing, BND, REP, REPNE, XACQUIRE and XRELEASE agree on every pair. W and L are compared for VEX, EVEX, XOP and MVEX. A legacy REX.W is compared as operand size 64. The instruction strings follow the same conventions but are not compared field by field.

### Reviewed differences

Counts are mode, code and form pairs.

| Field | Reason | Count | Explanation |
|---|---|---:|---|
| modes | id-branch-width | 185 | iced splits near and short branches, LOOP and JCXZ by operand size. Varcha's ID covers every target width and keeps 66h as a modifier, so its modes are the union. The 16-bit near forms are long-mode forms only with `AMD_BRANCHES`. |
| modes | id-mpx-width | 10 | BNDLDX and BNDSTX have 32- and 64-bit IDs, matching XED's `BND32` and `BND64` forms. |
| modes, operand size | id-nop-width | 3 + 3 | Bare 90 keeps its width-independent ID. An explicit 66 90 has the selected width in 16-bit code and another ID in 32- and 64-bit code. See [ENCODER.md](ENCODER.md#pinned-results). |
| operands | id-register-memory | 42 | VEX VBROADCASTSS and VBROADCASTSD have one Varcha ID for both sources, iced two codes. KMOV has separate Varcha register and memory IDs, iced one code. |
| prefix | reader-f2-selector | 3 | F2 0F 09 has its own form ID, parallel to F3 0F 09. iced and XED decode it as WBINVD. See [the decoder audit](#decoder-audit). |
| lock | cmpxchg486-lock | 6 | The early 486 CMPXCHG opcodes take LOCK like CMPXCHG. iced forbids it. |
| cpl0 | vmcall-non-root | 3 | VMCALL in VMX non-root operation exits at any CPL. Varcha reports CPL 0 only when every state requires it. |
| cpl0 | udbg-privileged | 6 | RDUDBG and WRUDBG carry iced's own `priv` annotation, which Varcha uses as CPL 0. iced's `must_be_cpl0` is false. See [HISTORICAL.md](HISTORICAL.md). |
| rounding | exact-conversion | 12 | W0 VCVTSI2SD and VCVTUSI2SD and VCVTDQ2PD and VCVTUDQ2PD are exact, as in XED. EVEX.b selects no rounding. See [ENCODER.md](ENCODER.md#pinned-results). |
| rounding | mvex-immediate-rounding | 8 | These MVEX conversions take their rounding from the immediate operand. |
| rounding, sae | mvex-undocumented | 3 + 3 | Undocumented MVEX VSIB forms. Varcha has no register form to carry a rounding or SAE control. |
| cpuid | cpuid-fma-avx | 288 | FMA with AVX, as in XED. See [CPUID-VECTOR.md](CPUID-VECTOR.md). |
| cpuid | cpuid-mmx-register | 57 | MMX-register SSE2 and SSSE3 forms also test MMX, as XED's SSE2MMX and SSSE3MMX conjunctions. See [CPUID-LEGACY.md](CPUID-LEGACY.md). |
| cpuid | cpuid-key-locker | 30 | Key Locker forms also test KL. See [CPUID-LEGACY.md](CPUID-LEGACY.md). |
| cpuid | cpuid-padlock-generation | 30 | SHA-512, the alternate RNG and the undocumented hash use the second-generation PadLock present and enabled bits. iced names the first generation. |
| cpuid | cpuid-os-enabled | 20 | XSAVE, XGETBV and the PKRU moves also test OSXSAVE or OSPKE, as in XED. |
| cpuid | cpuid-amd-prefetch | 18 | The Intel query leaves PREFETCH unclassified. `cpuid::requirements_for(i, Vendor::Amd)` returns the AMD alternatives. |
| cpuid | cpuid-direct-test | 15 | 512-bit BF16 and VP2INTERSECT list the direct extension test. Foundation support is a profile requirement. See [CPUID-VECTOR.md](CPUID-VECTOR.md). |
| cpuid | cpuid-svm | 12 | VMGEXIT also tests SVM, and STGI and SKINIT accept SVM Lock, per the AMD APM. See [CPUID-LEGACY.md](CPUID-LEGACY.md). |
| cpuid | cpuid-unclassified | 12 | No direct CPUID test is classified for XCRYPTCTR, the withdrawn PCOMMIT or VMFUNC, which VMX capability MSRs enumerate. |
| cpuid | cpuid-fisttp | 9 | FISTTP belongs to SSE3. |
| cpuid | cpuid-obsolete-x87 | 9 | FNENI, FNDISI and FNSETPM stay unclassified. |
| cpuid | cpuid-sgx | 6 | ENCLS and ENCLU test the SGX bit of leaf 7 as in the SDM. iced uses SGX1 in leaf 12. |
| cpuid | cpuid-amx-tile | 6 | AMX operations also test AMX-TILE, with the AVX10 mirror as an alternative. See [AMX.md](AMX.md). |
| cpuid | cpuid-long-mode | 4 | FXSAVE64 and FXRSTOR64 test long mode. LAHF and SAHF test their 64-bit bit. |
| cpuid | cpuid-ptwrite | 4 | PTWRITE also tests Intel PT. |

Nothing remains open. A new difference outside these reasons fails the client.

## Decoder audit

The comparison raised three questions for the decoder. Each answer below has been checked against the pinned XED kit through [its adapter](../../tools/xed_inventory.c), iced's tables and Intel's documentation.

* **GETSEC with 66.** The SDM lists GETSEC as NP 0F 37. XED's pattern is `0x0F 0x37 no_refining_prefix norex2_prefix`, and `no_refining_prefix` means `REP=0 OSZ=0`, so XED has no decode of `66 0F 37` in any mode. iced marks the opcode NP. The reader accepted 66 silently. It now keeps the structural record with `INVALID_ENCODING`, unavailable with an invalid-opcode fault, and strict decoding returns `Invalid`. Checked encoding refuses the record. The [system test](tests/system.rs) covers all three modes. F2 and F3 0F 37 already returned `Unsupported`. The Cyrix `WRSHR` reading of `66 0F 37` is unchanged. The four `reader-ignores-66` pairs are gone.
* **Knights Corner VEX.L.** The reader already marks VEX.L=1 on the KNC VEX forms as a reserved field: the record is unavailable and strict decoding rejects it, matching iced's `VEX.128` (L0) table entries. `op_info` reported `LIG` only because the L=1 variant keeps the same form ID. Its probe now ignores a variant with that reserved KNC field, so the 48 `reader-knc-lig` pairs report L0 and match iced.
* **F2 0F 09.** Both references read it as WBINVD with an ignored prefix: iced's `Wbinvd` and XED's `WBINVD` IFORM (`0x0F 0x09 WBNOINVD=1 REP!=3`). The SDM defines only `0F 09` (WBINVD) and `F3 0F 09` (WBNOINVD). Varcha decodes the same WBINVD operation, operands, effects and availability, but keeps a separate form ID whose canonical encoding retains F2, just as F3 0F 09 keeps its own WBNOINVD ID. Form IDs are append-only, and the operation-level fields agree, so the three pairs remain a reviewed difference of form identity.

## Limits

The opcode notation follows iced's conventions where both libraries have the concept. APX REX2 forms print `REX2` before the opcode, and APX map 4 uses `MAP4`. iced predates APX and AVX10.2, so those forms are checked only by the round trip. Validity and CPU support are separate: the CPUID column is the same as `cpuid::requirements`, and availability still depends on the profile. MVEX swizzle, conversion and eviction-hint properties are not part of the record.
