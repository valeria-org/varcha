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

## APX and AVX10.2

iced predates APX, AVX10.2, AVX10.3 and the other extensions listed below, so these forms take their second reference from the pinned [Intel XED 65b44abb](https://github.com/intelxed/xed/tree/65b44abb914477fa25fbe78f0dcc6abd4d6586f1) and from LLVM 21: `llvm-mc` 21.1.8 and the X86 TableGen records of `llvmorg-21.1.0`. [The checker](../../tools/check_opinfo_refs.py) compares the canonical encoding and every `OpInfo` field with a counterpart. All three are read at run time. Nothing enters the product.

### Method

The [`opinfo_refs` example](examples/opinfo_refs.rs) lists every form ID of the default profile in the three modes with a register and a memory representative where they exist: its bytes from `encode` at IP 0, the Intel listing, every `OpInfo` field, `cpuid::requirements`, the explicit operands the representative reads and writes and the flags it reads and changes. With `--decode` it reads bytes back. A form is selected when Varcha (REX2, map 4 or an APX_F test, or an AVX10 version 2 test), XED's CPUID records (`APX_F`, `AVX10_VER2`) or LLVM's predicates call it APX or AVX10.2. Varcha's AVX10 version 3 forms are included as well. LLVM 21 has none of them, so XED is their only reference. So is every form whose mnemonic the [pinned iced](https://github.com/valeria-org/iced/blob/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/mnemonic.rs)'s `Mnemonic` enum lacks, read from `--iced`: the newer extensions in the table below.

| Class | 16-bit IDs | 32-bit IDs | 64-bit IDs | Rows |
|---|---:|---:|---:|---:|
| APX | | | 2,962 | 5,302 |
| AVX10.2 | 258 | 258 | 262 | 1,556 |
| AVX10.3 | 171 | 171 | 171 | 990 |
| Mnemonic absent from iced | 25 | 25 | 125 | 210 |
| Named AVX10.2 only by LLVM's predicates: EVEX SM4 | 6 | 6 | 6 | 36 |

The forms whose mnemonic iced lacks, and which reference reads them:

| Extension | Mnemonics | Pairs | XED | LLVM 21 |
|---|---|---:|---|---|
| ACE v1 and v2 | BSRINIT, BSRMOVF/H/L, TILEMOVROW and TILEMOVCOL from ZMM, 21 TOP outer products | 31 | yes | no |
| AVX10 BMM and BFLY | VBITREV, VBMACOR16X16X16, VBMACXOR16X16X16, VPMLDSABFLYDQ | 30 | yes | no |
| AMX-AVX512 | TCVTROWD2PS, TCVTROWPS2BF16H/L, TCVTROWPS2PHH/L, TILEMOVROW to ZMM | 12 | yes | yes |
| AMX-FP8, AMX-MOVRS | TDPBF8PS, TDPBHF8PS, TDPHBF8PS, TDPHF8PS, TILELOADDRS, TILELOADDRST1 | 6 | yes | yes |
| AMX-TRANSPOSE, AMX-TF32 | T2RPNTLVWZ0/1 and their RS, T1 and RST1 forms, TTRANSPOSED, TTDPBF16PS, TTDPFP16PS, TTCMMIMFP16PS, TTCMMRLFP16PS, TCONJTCMMIMFP16PS, TCONJTFP16, TMMULTF32PS, TTMMULTF32PS | 17 | no | yes |
| MOVRS | MOVRS, VMOVRSB/W/D/Q, PREFETCHRST2 | 19 | yes | yes |
| USER_MSR | URDMSR, UWRMSR | 4 | yes | yes |
| IBHF, AMD UDB | IBHF, UDB | 2 | yes | no |
| CMPccXADD spellings | CMPAEXADD, CMPAXADD, CMPEXADD, CMPGEXADD, CMPGXADD, CMPNEXADD | 12 | yes | yes |
| Zhaoxin | MONTMUL2, XMODEXP, XRNG2, XSHA384, SM2, SM3, SM4 | 42 | no | no |

The six CMPccXADD condition spellings and six of the seven Zhaoxin operations are in iced under other names, CMPNBEXADD and the like, and XSHA512_ALT, CCS_HASH, VIA_UNDOC_F30FA6F0/F8, CCS_ENCRYPT and XSTORE_ALT, which the [iced comparison](#comparison-with-iced) and the [family inventories](FAMILIES.md) cover. The rest have no iced counterpart.

The [test-only XED adapter](../../tools/xed_opinfo.c) decodes each byte string with chip `ALL` and prints the IFORM, the ISA set with its CPUID records, the attributes, every non-zero decoder field (map, VEX prefix, W, VL and VL_IGN, REX2, ND, NF, EOSZ, broadcast and rounding fields), each operand's visibility, action, width and register, the RFLAGS record and XED's own encoding of what it decoded. `llvm-mc --disassemble --show-encoding --show-inst` gives LLVM's record and LLVM's own encoding of it, and the record's TableGen fields give the map, prefix, opcode, form, W, L, EVEX capabilities, operands, constraints, predicates and EFLAGS uses. Both references also decode single-field variants of each row: W flipped, ModRM.reg flipped, a writemask, zeroing, EVEX.b, and for memory forms a LOCK prefix. XED says W is ignored when the flipped bytes give the same IFORM and operands, and ModRM.reg selects the form when the flipped value changes the IFORM. LLVM says W is ignored when its disassembler returns the same record.

Each field of each row is compared with each reference that has a counterpart. When the encodings differ, XED decodes the reference's bytes, and they count as an equivalent encoding only if XED reads the same ICLASS with the same registers and memory widths and Varcha decodes them, available, to the same listing. A REX2 form has a legacy twin, the form Varcha decodes when REX2 becomes REX and the 0F escape. When the twin shows the same difference with the same reference, the REX2 form inherits it as `legacy-inherited`: that difference belongs to the legacy form, which the [iced comparison](#comparison-with-iced) and the [XED inventory](XED-INVENTORY.md) already review.

### Results

The table counts rows. Of 163,635 XED and 106,367 LLVM field observations, 155,910 and 100,353 agree. Every difference belongs to one of the 31 XED and 25 LLVM classes below, and the checker pins each count.

| Field | XED agree | XED reviewed | LLVM agree | LLVM reviewed |
|---|---:|---:|---:|---:|
| Full-span decoding | 8,021 | 73 | 6,638 | 1,456 |
| Re-encoded bytes | 4,501 | 3,520 | 4,731 | 1,907 |
| Encoding space | 8,021 | 0 | 4,741 | 1,897 |
| Map | 8,021 | 0 | 6,638 | 0 |
| Mandatory prefix or pp | 6,016 | 0 | 6,619 | 19 |
| Opcode | 8,021 | 0 | 6,637 | 1 |
| ModRM.reg extension | 7,630 | 267 | 6,631 | 7 |
| Fixed ModRM.rm | | | 115 | 0 |
| Operand size | 2,655 | 4 | 835 | 16 |
| W | 6,327 | 37 | 4,649 | 70 |
| L | 6,016 | 0 | 1,641 | 12 |
| Operand kinds in order | 7,739 | 282 | 6,323 | 315 |
| Memory width | 3,856 | 33 | 3,164 | 7 |
| Broadcast element width | 1,320 | 0 | 808 | 0 |
| Writemask | 2,701 | 0 | 1,616 | 0 |
| Zeroing | 2,692 | 9 | 1,616 | 0 |
| Rounding, SAE | 1,381 each | 0 | 808 each | 0 |
| LOCK, XACQUIRE, XRELEASE | 3,889 each | 0 | | |
| CPL 0 | 8,006 | 15 | | |
| NDD, NF, ZU | 8,017, 8,021, 8,021 | 4 | 6,638 each | 0 |
| CPUID | 5,569 | 2,452 | 2,665 | 60 |
| 64-bit-only modes | 5,384 | 0 | | |
| Explicit operand access | 7,689 | 245 | 6,274 | 91 |
| RFLAGS read and changed | 7,237 | 784 | 6,482 | 156 |

### Reviewed classes

Counts are rows. Several classes name a reference limitation, a difference where the reference is wrong or cannot express the form. The others are conventions of form identity, where Varcha's form ID fixes a choice that the reference makes freely.

| Field | Reference | Class | Count | Explanation |
|---|---|---|---:|---|
| bytes, encoding | both | rex2-identity | 1,787 XED, 1,809 + 1,897 LLVM | A REX2 form ID keeps REX2. Without an extended register both references emit the same instruction with REX or nothing in its place and the 0F escape, byte for byte. |
| bytes | XED | equivalent:direction, count-one, alias-group | 163 + 224 + 192 EVEX, 48 + 64 + 25 REX2 | XED's encoder picks the other operand direction, the D0/D1 form for a count of 1, or SHL /6 for /4 and the reverse. Varcha's form ID fixes the opcode and ModRM.reg. |
| bytes | XED | equivalent:short-form, x87-alias, other-opcode | 7 + 5 + 16 REX2 | With REX2 removed, XED picks the 58+r or B0+r form, the D8 form of an x87 alias, another reserved NOP opcode, or MOVQ's 0F 6E/7E with REX.W. |
| bytes | XED | equivalent:ignored-w, implicit-lock, prefix-order | 4 + 4 + 10 REX2 | XED adds a REX.W that FLDENV, FNSTENV, FRSTOR and FNSAVE ignore in long mode, writes XCHG's implicit LOCK, or places 66 or 67 after F2 or F3. |
| bytes | XED | equivalent:movzxc | 8 | XED encodes the AVX10.2 zero-extending VMOVD and VMOVW memory forms with the AVX-512 opcodes, which perform the same transfer. |
| bytes | LLVM | equivalent:ignored-66, ignored-w, modrm-rm | 18 + 21 + 21 | With REX2 removed, LLVM drops a 66 or W that MOV Sreg and NOP ignore and the ModRM.rm that LFENCE, MFENCE and SFENCE ignore. Varcha's form IDs keep them. |
| bytes | both | rex2-identity+legacy-inherited | 1 XED, 9 LLVM | As the legacy twin. |
| bytes | XED | xed-encoder-evex16 | 878 | XED's encoder cannot encode EVEX in 16-bit code. Its decoder reads the bytes. |
| bytes | XED | xed-encoder-movzxc | 8 | XED's encoder fails on the register forms of the AVX10.2 VMOVD zero-extending copies. |
| bytes | XED | xed-encoder-drops-zu | 56 | XED re-encodes IMULZU as IMUL without EVEX.ND, which its own decoder reads as IMUL. |
| bytes | XED | xed-encoder-other-iclass | 20 | XED's encoder emits bytes that its own decoder reads as another instruction: PREFETCHWT1 for the reserved 0F 0D /4 to /7 prefetches and RDSSPQ for the register forms of the reserved NOPs 0F 19 to 0F 1E. |
| bytes, operands, operand size | LLVM | llvm-ppx-without-w | 4 + 2 + 2 | LLVM 21 reads REX2 PUSH and POP with W=0 as PUSHP and POPP and ignores 66. The [APX specification](https://cdrdv2-public.intel.com/861610/355828-007-intel-apx-spec.pdf) and XED require REX2.W=1 for the hint. |
| bytes, pp, operands, RFLAGS | LLVM | llvm-rex2-mandatory-prefix | 13 + 13 + 10 + 2 | LLVM 21 ignores a mandatory 66 or F3 before REX2: it reads VMGEXIT as VMMCALL, MCOMMIT as MONITORX, TPAUSE as a fence and MOVMSKPD, MOVQ, PEXTRW, PINSRW and PMOVMSKB as their MMX or packed-single forms. XED reads them as Varcha does. |
| bytes | LLVM | llvm-drops-operand-size | 6 | LLVM drops 66 from REX2 ENTER, LEAVE, FLDENV, FNSTENV, FRSTOR and FNSAVE, which changes the stack or image width. XED keeps it. |
| decode | LLVM | llvm-lacks-test-alias, llvm-lacks-sal-alias, llvm-lacks-nf-zu | 128 + 96 + 12 | LLVM has no CTEST F6/F7 /1 or EVEX SAL /6 record and no `{nf} imulzu`. XED reads all three. |
| decode | LLVM | llvm-predates-avx10.3, llvm-predates-extension | 990 + 98 | LLVM 21 has no AVX10.3, ACE, BMM, BFLY, IBHF or UDB records. |
| decode | XED | xed-lacks-amx-transpose-tf32 | 25 | Intel withdrew AMX-TRANSPOSE in [ISE revision 059](https://cdrdv2-public.intel.com/865891/319433-059-architecture-instruction-set-extensions-programming-reference_2025-0930.pdf#page=6) and AMX-TF32 in [revision 062](https://cdrdv2-public.intel.com/932753/319433-063-architecture-instruction-set-extensions-programming-reference.pdf#page=7), and the kit no longer defines them, promoted or not. LLVM 21 still does. See [AMX.md](AMX.md#feature-selection). |
| decode, bytes, pp | both | no-zhaoxin-reference | 42 XED, 36 + 6 + 6 LLVM | Neither reference has Zhaoxin's MONTMUL2, XMODEXP, XRNG2, XSHA384, SM2, SM3 or SM4. LLVM reads SM2's F2 0F A6 C0 as MONTMUL. See [VENDOR.md](VENDOR.md) and the list below. |
| group | XED | alias-group | 256 | XED reads CTEST /0 and /1 and the EVEX SHL /4 and SAL /6 with one IFORM. Varcha decodes the other ModRM.reg value, available, with the same listing but its own alias form ID, so ModRM.reg is part of the ID. |
| access, memory width | XED | prefetch-address-only | 3 + 3 | XED gives PREFETCHRST2 a 64-byte read. Varcha reports a byte operand used only as an address, as for every PREFETCHh form and as iced does. |
| zeroing | XED | zeroing-memory-destination | 9 | The AVX10.3 VPMOVSSDB form ID takes `{z}` on its register destination. With a memory destination zeroing raises #UD, and Varcha's reader marks that variant unavailable, as XED rejects it. The flag describes the form ID, as iced's down-converting stores do. |
| L | LLVM | llvm-comxsh-length | 12 | LLVM 21's VCOMXSH and VUCOMXSH records require L'L = 00, unlike its SS and SD records and XED, which ignore it. See the COMX entry under [corrected](#corrected). |
| W | LLVM | llvm-ignores-w | 1 | LLVM's disassembler accepts W=1 on TCONJTCMMIMFP16PS, which Intel's AMX tables give as W0, as for the other AMX operations. XED has no AMX-TRANSPOSE. |
| W | LLVM | llvm-rejects-ignored-w | 69 | LLVM rejects EVEX.W=1 on the promoted SETcc, SETZUcc, ENQCMD, ENQCMDS, MOVDIR64B, RDMSR and WRMSRNS. XED's patterns leave W free and Varcha ignores it. |
| memory width | LLVM | llvm-movzxc-store-width | 3 | As the `llvm-movzxc-store-width` row of [DIFFERENCES.psv](DIFFERENCES.psv). |
| ndd | XED | push2-pop2-nd | 4 | PUSH2, PUSH2P, POP2 and POP2P need EVEX.ND=1 to carry the second register, and XED tags them APX_NDD. They are not new-data-destination forms. |
| operands | LLVM | llvm-shift-one, llvm-absolute-immediate | 192 + 1 | LLVM omits the count 1 of D0/D1 shifts (`llvm-shift-one` in [DIFFERENCES.psv](DIFFERENCES.psv)) and types JMPABS's target as `i64imm`. |
| CPUID | XED | rex2-adds-apx-f | 1,706, and 208 with legacy-inherited | REX2 adds APX_F to each alternative of the legacy form, as [CPUID-LEGACY.md](CPUID-LEGACY.md) describes. XED's REX2 IFORMs keep the legacy ISA set. |
| CPUID | XED | apx-nci-intel-table | 530 | APX_NCI_NDD_NF follows the Intel APX instruction tables, not XED's `_N3` labels, as in [APX-CENSUS.md](APX-CENSUS.md#independent-feature-check). |
| CPUID | LLVM | llvm-avx10.2-predicate | 60 | LLVM gates EVEX SM4, VMOVRS and the AMX-AVX512 row transfers on AVX10.2. XED and Varcha require the extension's own bit with AVX10. |
| access | both | ccmp-false-source | 54 XED, 46 LLVM | CCMPF and CTESTF never compare, so Varcha reports no register read. Both references give one access for every source condition. |
| RFLAGS | XED | xed-ccmp-condition-read | 756 | XED's CCMP and CTEST flag records leave out the read of the flags the source condition tests. |
| RFLAGS | LLVM | ccmp-constant-condition, llvm-vmx-flags | 92 + 2 | LLVM's CCMP and CTEST records use EFLAGS for the always-true and always-false conditions too. Its EVEX INVEPT and INVVPID records define no EFLAGS, although VMX instructions report failure in CF and ZF. |
| several | both | legacy-inherited | 609 XED, 337 LLVM | A REX2 form shows the same difference as its legacy twin. With XED: operand kinds 282 (operands XED hides, such as string, MMX and x87 implicit operands), access 188 (conditional moves, reserved NOPs, prefetches), W 37 (iced's W1 width forms, which XED reads with W ignored), memory width 30 (address-only LEA, cache-line prefetches), RFLAGS 28, CPL 0 15 (SVM, MONITOR, MWAIT, VMCALL), ModRM.reg 11, CPUID 8 and operand size 4 (XED reads 0F 1A and 0F 1B as MPX), decoding 6 (UD0 with 66). With LLVM: operand kinds 110, decoding 96 (aliases LLVM lacks, such as SAL /6, TEST /1 and the x87 aliases), RFLAGS 60, access 45, operand size 14, ModRM.reg 7, memory width 4 and opcode 1. |

One class follows Intel's documents where a reference disagrees, and needs a decision if they change: `apx-nci-intel-table`, where XED's `_N3` labels differ from the APX tables.

### Without a reference

No reference on this host reads 45 mode and form pairs:

* **Zhaoxin, 42.** MONTMUL2, XMODEXP, XRNG2, XSHA384, SM3 and SM4 with each address size, and SM2. iced has the first six operations as VIA_UNDOC_F30FA6F0, VIA_UNDOC_F30FA6F8, XSTORE_ALT, XSHA512_ALT, CCS_HASH and CCS_ENCRYPT, and the [family inventory](FAMILIES.md) compares them. SM2 has no reference here: iced reads F2 0F A6 C0 as an invalid MONTMUL, XED rejects it and LLVM reads MONTMUL. Varcha follows Zhaoxin's documentation in [VENDOR.md](VENDOR.md).
* **UD0 with REX2, 3.** XED's `ALL` chip reads 0F FF without ModRM, and LLVM 21 has no UD0 record. iced covers the legacy forms as UD0_R16_RM16, UD0_R32_RM32 and UD0_R64_RM64.

### Corrected

* **Map-4 length.** In APX map 4, EVEX bit 4 is ND, not EVEX.b. `op_info` read it as a rounding selector on register forms and reported `LIG` for the 538 NDD, ZU, PUSH2 and POP2 IDs that set it. Both decoders reject L'L ≠ 00 there. The probe now skips map 4, so these IDs report L0, `EVEX.LZ`, as XED's `VL128` patterns do. See the [regression](tests/opinfo.rs).
* **COMX length.** VCOMXSS, VCOMXSD, VCOMXSH and their unordered forms marked any L'L ≠ 00 unavailable, citing Intel 361050-004 chapter 8. XED reads all six with L'L ignored, as VCOMISS, and LLVM the SS and SD ones. Default decoding now ignores L'L there with the same form IDs: L'L = 3 without EVEX.b stays reserved, as for every scalar form, and strict decoding keeps Intel's L'L = 00. `op_info` reports LIG. The 36 XED and 12 of the 24 LLVM `comx-ll-zero` differences are gone; the other 12 are `llvm-comxsh-length`. See the [regression](tests/avx10_v2.rs).
* **Promoted tile configuration.** The EVEX LDTILECFG and STTILECFG now report AMX-TILE or ACE, each with APX_F, as their VEX forms and their availability already did. XED adds the ACE path to `APX_F_AMX_BASE` in [ace-1/cpuid.xed.txt](https://github.com/intelxed/xed/blob/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles/ace-1/cpuid.xed.txt#L25). The [APX census](APX-CENSUS.md#cpuid-requirements) now reads that line too.

### Reproduce

On rustbox the XED kit is the one built in the mishegos checkout from the same commit, and the TableGen dump is that of the [LLVM inventory](LLVM-INVENTORY.md#reproduce) (SHA-256 `a8d1d6b7…`).

```sh
kit=/home/claude/projects/mishegos/src/worker/xed/xed/kits/xed-mishegos
llvm=/home/claude/projects/refs/llvm-21.1.0/llvm-project/llvm
mkdir -p target/a5ref
clang -O2 -Wall -Wextra -Werror -I "$kit/include" tools/xed_opinfo.c -L "$kit/lib" -lxed \
    -Wl,-rpath,"$kit/lib" -o target/a5ref/xed_opinfo
llvm-tblgen-21 -dump-json -I "$llvm/include" -I "$llvm/lib/Target/X86" \
    "$llvm/lib/Target/X86/X86.td" -o target/a5ref/x86-21.json
cargo build --release -p varcha-x86 --all-features --example opinfo_refs
python3 -I -B tools/check_opinfo_refs.py --varcha target/release/examples/opinfo_refs \
    --xed target/a5ref/xed_opinfo --llvm-mc llvm-mc-21 --tablegen target/a5ref/x86-21.json \
    --iced ../iced
```

`--details` prints an example of every class and `--rows FILE` writes one line per difference. `--encoder-details FILE` also checks the [70 other valid choices](ENCODER.md#apx-avx102-and-the-70-other-choices) of the iced encoder comparison. The run takes a few seconds.

## Limits

The opcode notation follows iced's conventions where both libraries have the concept. APX REX2 forms print `REX2` before the opcode, and APX map 4 uses `MAP4`. APX, AVX10.2, AVX10.3 and the newer extensions have [XED and LLVM](#apx-and-avx102) as their second reference instead of iced, apart from the [45 pairs](#without-a-reference) no reference here reads. Fields without a counterpart there, such as the opcode and instruction strings, MVEX properties and `rm_group` outside LLVM's fixed-ModRM records, are checked only by the round trip. Validity and CPU support are separate: the CPUID column is the same as `cpuid::requirements`, and availability still depends on the profile. MVEX swizzle, conversion and eviction-hint properties are not part of the record.
