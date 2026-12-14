# Evidence for undefined x86 status flags

`flags_for` and `flags_with` return the architectural answer separately from an optional observation. A missing observation leaves every architecturally undefined bit unknown. An individual bit can be covered by one of the five observation masks or by the overflow expression below. The default `Architectural` profile never infers a value for an undefined bit. The caller must select a model. No host instruction or processor detection runs as part of these queries.

These records describe successful long-mode instructions. Unavailable instructions, forbidden LOCK prefixes, APX promotions, other modes and masked zero shift counts receive no refinement. The source archive documents the broader shift, product and register logic rules in `backends/x86/README.md` under “Undefined flags”. The local [i5-9600KF hypervisor profile](../../coverage/x86-9600kf.md) remains limited to its eight recorded operand selections. It inherits none of the additional rules below.

## Published model data

The [libLISA study](https://liblisa.nl/publications/liblisa-oopsla24/05-results/) reports five x86-64 targets. Its [observer](https://liblisa.nl/publications/liblisa-oopsla24/04-approach/) ran userspace instructions inside QEMU with KVM acceleration. The archive contains synthesized instruction semantics based on those observations. No stepping or microcode revision is assumed. The rules describe the particular measured models and core types. They give no guarantee for a whole CPU family, another virtual machine or a bare-metal deployment.

| Profile | Archive member | Matching synthesis rows | Canonical encodings checked |
| --- | --- | ---: | ---: |
| `Ryzen3900X` | `amd-3900x.json` | 2,257 | 707,788 |
| `Ryzen7700X` | `amd-7700x.json` | 2,259 | 717,310 |
| `Intel13900E` | `i9-13900-e.json` | 2,257 | 717,516 |
| `Intel13900P` | `i9-13900-p.json` | 2,193 | 717,516 |
| `XeonSilver4110` | `intel-xeon-silver-4110.json` | 2,191 | 705,996 |
| Total | | 11,157 | 3,566,126 |

A synthesis row can cover many register choices and immediate values. Several rows can match the same encoding. The final column counts distinct profile and encoding pairs in the comparison. It does not count individual hardware executions.

## Additional observations

In this table, the two Ryzen columns of evidence are combined only where their rows agree. The Intel results cover both listed i9 core types and the listed Xeon. The table covers register operands and explicit immediates. Register forms use the low sixteen general-purpose registers and the high bytes where indicated. Direct memory operands have a separate comparison below. No new 16-bit, segment-override or address-override rules follow from these rows.

| Form | Ryzen 3900X and 7700X | i9-13900 E, i9-13900 P and Xeon Silver 4110 |
| --- | --- | --- |
| BT, BTS, BTR, BTC r32/r64 with a same-width register or imm8 | Preserve OF, SF, AF, PF | Preserve OF, SF, AF, PF |
| BSF, BSR r32/r64 with a same-width register | 3900X only preserves CF, PF, AF, SF, OF | Unknown |
| DIV, IDIV using the divisors below | Preserve CF and OF, set AF, clear PF, ZF and SF | Preserve all six arithmetic status bits |
| SHLD, SHRD r32/r64, register, imm8 | Set AF | Clear AF |
| VEX ANDN, BLSI, BLSMSK, BLSR, BZHI r32/r64 | Clear AF, PF from low-byte parity | Clear AF and PF |
| VEX BEXTR r32/r64 | Set AF and clear SF | Clear AF, PF and SF |
| Immediate OR, AND, XOR and TEST forms below | Clear AF | Clear AF |

- DIV and IDIV cover all 18 byte registers independent of AX, including CH, DH and BH. AL and AH are excluded. The 32/64-bit forms exclude both halves of the dividend. The unsigned Ryzen 7700X DIV r64 row carries an error marker and is excluded. Its IDIV r64 row passed separately. The query assumes no division fault.
- Double shifts cover every imm8 whose low five bits for r32 or low six bits for r64 give a nonzero count. OF remains unspecified when architecturally undefined. CL forms lack uniform evidence across the selected rows.
- BMI1 and BMI2 use the canonical VEX.L=0 register encodings. For BEXTR the Ryzen parity expressions have additional terms. PF stays unresolved for BEXTR on both Ryzen models.
- Immediate logic covers `0C`, `24`, `34`, `A8` on AL, `80 /1 /4 /6` and `F6 /0` on all 20 byte registers, and `83 /1 /4 /6` on 32/64-bit registers. AH through BH account for 20,480 profile and encoding pairs. All 256 byte patterns are included. Wide immediates are outside this comparison.
- A zero bit-scan source does not establish a destination value. Only flag outputs are compared. The 3900X omits the undefined flags from its BSF and BSR outputs. The other four profiles lack complete computations for those bits.

## Direct memory operands

The comparison includes 1,243,056 profile and encoding pairs with one explicit memory operand. These rules require canonical 64-bit addressing of the form `[base]` with the minimum REX prefix. The twelve possible bases are RAX, RCX, RDX, RBX, RSI, RDI, R8, R9, R10, R11, R14 and R15. RSP and R12 need a SIB byte. RBP and R13 need a displacement. The query checks the original ModRM for decoded instructions and the effective operands for checked constructions. A redundant SIB, even a zero displacement encoded explicitly, a PC-relative target, a segment or address override, LOCK and extra prefixes are outside this comparison.

| Form | Observation on successful execution | Profile and encoding pairs |
| --- | --- | ---: |
| DIV, IDIV m8/m32/m64 | Both Ryzen models preserve CF and OF, set AF and clear PF, ZF and SF. The three Intel targets preserve all six status flags. | 360 |
| BT, BTS, BTR, BTC m32/m64 with a same-width register or imm8 | Preserve OF, SF, AF and PF on all five targets. | 130,560 |
| BSF, BSR r32/r64 with m32/m64 | Ryzen 3900X preserves CF, PF, AF, SF and OF. The other four targets stay unknown. | 768 |
| SHLD, SHRD m32/m64, register, imm8 | At nonzero masked counts, Ryzen sets AF and Intel clears AF, subject to the gap below. | 936,960 |
| OR, AND, XOR between a register and memory in either direction, TEST memory with register | Clear AF at 8, 32 and 64 bits, subject to the OR gap below. | 20,808 |
| OR, AND, XOR m8/m32/m64 with imm8 and TEST m8 with imm8 | Clear AF. These cover `80 /1 /4 /6`, `83 /1 /4 /6` and `F6 /0` with every immediate byte. | 153,600 |

These are flag observations only. The comparison assumes the memory access succeeds and a division completes without fault. A dividend register can supply the address. Ryzen 7700X DIV m64 has independent evidence even though DIV r64 has an error marker. In a memory bit string the register bit offset can still affect which address the processor accesses. Bit scans make no prediction about the destination on zero input. The double-shift comparison leaves undefined OF unresolved and excludes CL counts.

The archive test also verifies **23,232 exclusions** outside the positive totals. Each of the following gaps leaves the architecture's undefined bits unresolved.

- SHRD m64, register, imm8 with the low six count bits in 49 through 63 has no AF computation in the broad rows at zero-based indices 20,685 for Ryzen 3900X and 94,508 for Xeon Silver 4110. Both rows use representative bytes `48 0F AC 00 31`. Some narrower entries overlap. The query requires consistent, complete evidence throughout the matching rows and keeps all 11,520 combinations per affected target unknown. Masked counts 1 through 48 have complete evidence.
- Ryzen 7700X has no compatible clean row for `09 /r` with a 64-bit memory destination. The test verifies all 192 combinations. The opposite direction `0B /r` and the 32-bit memory destination are checked separately and retain the clear-AF rule.

## Result parity

For the five VEX register forms ANDN, BLSI, BLSMSK, BLSR and BZHI on the two recorded Ryzen systems, `from_result` contains PF. `observation.with_result(value)` resolves PF to one for an even number of one bits in the low byte and zero otherwise. The product and prior-flag inputs never substitute for this destination. The architectural undefined mask stays unchanged. These observations exclude BEXTR, memory operands and APX-promoted forms.

The [archive reader](tests/liblisa.py) checks 20 synthesis rows, two operand widths per operation per model. The same rows match 35,840 profile and encoding pairs within the preceding comparison. It checks which fields supply each input and validates the expressions using libLISA’s [even parity and mask semantics](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/ops.rs#L239-L294). The BLSI expression checks whether the low source byte is zero. BLSMSK tests whether the low bytes of the source and its predecessor have the same parity. Both yield the parity of the destination. ANDN, BLSR and BZHI compute parity on the masked result. The test exhausts all 527,360 low-byte input combinations across these 20 rows, independently of register selection. These are checks of published expressions. They do not measure additional processors.

## Auxiliary carry on register logic and shifts

This [separate comparison](tests/auxiliary.py) covers **266,080** observed AF results and **22,720** gaps. It uses its own counts outside the encoding table above because the CL tests vary the count independently of the bytes. All five profiles clear AF on the covered AND, OR, XOR and TEST forms. With a nonzero masked shift count, the two Ryzen profiles set AF and the three Intel profiles clear AF. The architectural result stays undefined.

| Profile | Logic | Shift by one | Shift by CL | Missing logic | Missing CL |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ryzen 3900X | 5,712 | 208 | 51,840 | 0 | 0 |
| Ryzen 7700X | 5,456 | 208 | 44,820 | 256 | 7,020 |
| i9-13900 E | 5,712 | 208 | 51,840 | 0 | 0 |
| i9-13900 P | 5,712 | 208 | 51,840 | 0 | 0 |
| Xeon Silver 4110 | 5,712 | 208 | 36,396 | 0 | 15,444 |
| **Total** | **28,304** | **1,040** | **236,736** | **256** | **22,464** |

Each of the seven opcode pairs covers both 32- and 64-bit registers in 256 combinations per width. The byte forms use 64 unprefixed pairs including AH through BH, and 240 pairs that require REX. The checker verifies AF against every matching clean row, including overlaps. On Ryzen 7700X, `REX.W 0B /r` OR lacks a matching clean register row. The opposite direction `09 /r` has one. The gap for a [direct memory operand](#direct-memory-operands) is in a different direction.

The `D0` through `D3` shifts use the same registers and four groups as the immediate comparison below, including `/6`. The checker walks all 256 CL bytes and proves the synthesized expressions with symbolic prior AF and unmasked RCX bits. When the masked count is zero the architectural value is preserved. The Rust comparison checks this separately in 7,040 cases, including encodings without a complete synthesis. If CL is unknown a covered form reports a nonzero guard.

The following CL combinations have missing rows or missing AF computations. Varcha leaves the bit unresolved even when a different register or instruction direction has a complete expression.

* On Ryzen 7700X these are SHR ECX, SAR R8D through R15D, all 64-bit SAR, and every group with destination RCX.
* On Xeon Silver 4110 these are SHL and its `/6` alias on AL through BL, every 32-bit register except ECX, and RCX. SHR also lacks evidence on EAX through EDI except ECX, and on every 64-bit register except RCX. The high bytes AH through BH have separate evidence.

For example `D2 F0` and `D2 F4` both identify the historical byte SAL alias. With CL equal to 3, the Xeon profile returns no observation for AL and AF clear for AH. A caller can inspect the reason through the [comparison and regression cases](tests/measured_flags.rs). Neither the general shift rule nor an immediate-count result fills these holes.

## Shifts with a direct memory operand

With `mod=00` the twelve bases RAX through RBX, RSI, RDI, R8 through R11, R14 and R15 each have their own tests. The pinned memory input must be read/write, unaligned, the right size and have zero offset. These checks cover 8-, 32- and 64-bit operands and all four shift groups. They assume the access succeeds. They exclude SIB, PC-relative addressing, displacements and redundant prefixes.

| Profile | Immediate | One | CL | Missing CL |
| --- | ---: | ---: | ---: | ---: |
| Ryzen 3900X | 35,904 | 144 | 35,904 | 0 |
| Ryzen 7700X | 35,904 | 144 | 26,880 | 9,024 |
| i9-13900 E | 35,904 | 144 | 35,904 | 0 |
| i9-13900 P | 35,904 | 144 | 35,904 | 0 |
| Xeon Silver 4110 | 35,904 | 144 | 13,440 | 22,464 |
| **Total** | **179,520** | **720** | **148,032** | **31,488** |

The 328,272 covered cases are separate from the register counts. Another 4,800 CL tests check masked zero. AF follows the register rule wherever a synthesis exists. For C0/C1 the extra OF and CF checks in the [immediate table](#immediate-shifts) also hold for these memory operands. The checker requires every matching clean computation of the selected width to agree.

The following CL cases have incomplete AF results. Here “extended” means R8 through R15 among the twelve bases, and SHL includes the `/6` alias.

* Ryzen 7700X lacks SAR byte with an unextended base, SHR byte with an extended base and every SHL qword.
* Xeon Silver 4110 lacks SHL and SHR byte with an extended base. For dwords it lacks all SHL, SAR with an unextended base and SHR with an extended base. For qwords only SHR has complete AF evidence.

For instance `48 D3 20` shifts a qword at RAX left by CL. The Ryzen 7700X and Xeon Silver 4110 profiles now return no AF observation on that encoding. `48 D3 28` shifts the same qword right and has an AF observation on all five targets. Broader sampled shift rules still carry the separate source link from the [backend overview](README.md#undefined-flags).

## Immediate shifts

The comparison covers 51,840 register shifts per model. The canonical `C0` encodings cover all 20 byte registers, including AH through BH. The `C1` encodings cover all 16 registers at each of 32 and 64 bits. Both include groups `/4` (SHL), `/5` (SHR), `/6` (the historical SAL alias) and `/7` (SAR). The archive covers the alias separately from the [documented shift opcodes](https://www.felixcloutier.com/x86/sal:sar:shl:shr).

Use the low five bits of the immediate, or the low six bits for a 64-bit destination. A masked count of zero preserves the flags. For every other count the Ryzen rows set AF and the Intel rows clear AF. The following observations apply in addition to that AF rule.

| Form and masked count | Both Ryzen models and i9-13900 E | i9-13900 P and Xeon Silver 4110 |
| --- | --- | --- |
| SAR, count greater than one | Clear OF | Clear OF |
| SHR, count greater than one | Clear OF | Unknown OF |
| SHR r8, count 9 through 31 | Also clear CF | Unknown CF |
| SHL and SAL r8, count 9 through 31 | Clear CF and OF | Unknown CF and OF |

For example, `C0 E8 09` (SHR AL, 9) leaves AF, CF and OF architecturally undefined. The i9-13900 E profile observes all three clear. The P profile establishes only AF clear. For a count of exactly eight the archive supplies no constant carry for these byte shifts. An unresolved bit can depend on operand data. No conclusions about these extra bits extend to CL counts, memory operands outside the direct subset or redundant prefixes.

## Immediate register rotates

The measured OF behavior depends on the processor. The comparison covers `C0 /0` through `C0 /3` on all 20 byte registers and `C1 /0` through `C1 /3` on all 16 dword and qword registers with canonical prefixes. The count is first masked to five bits for 8- and 32-bit operands or six bits for 64-bit operands. The [architectural contract](https://www.felixcloutier.com/x86/rcl:rcr:rol:ror) keeps the masked counts zero and one outside this refinement. For byte RCL and RCR the comparison also excludes full carry rings at 9, 18 and 27. The data cannot be extrapolated to memory, CL counts, redundant prefixes or 16-bit registers.

| Operation | Ryzen 3900X, Ryzen 7700X and i9-13900 E | i9-13900 P and Xeon Silver 4110 |
|---|---|---|
| ROL | XOR of the high and low bits of the rotated value | Prior OF |
| ROR | XOR of the two high bits of the rotated value | Prior OF |
| RCL | XOR of the high bit of the rotated value and outgoing carry | XOR of the two high bits of the original value |
| RCR | XOR of the two high bits of the rotated value | XOR of the original high bit and incoming carry |

For example, `C0 D8 02` is `rcr al, 2`. On the E-core profile the inputs to OF are AL bit 0 and incoming CF. On the P-core profile they are AL bit 7 and incoming CF. For AL = 1 and CF = 0 the two models report OF set and clear respectively. In both cases architectural OF remains undefined.

`Refinement::overflow` holds the unresolved XOR terms. Interpret `operand_mask` relative to the original operand. For AH supply the high byte itself. XOR the selected bits with the incoming CF when `carry` is true and with `invert`. Use `with_operand(value)` and `with_carry(cf)` in either order. The `prior` field of `FlagInputs` also supplies CF. For the preserved-OF rules, `from_prior` or a supplied prior flags word describes the entire answer.

The [reader](tests/liblisa.py) checks 91,200 byte-register profile and encoding pairs against 1,092 distinct synthesis rows in the published archive. Of these, 120 omit OF from their outputs and model its preservation. The other 972 compute OF. For each of those expressions the reader verifies the register mapping and byte lane, discovers which two input bits affect OF and tests all 512 possible byte and carry inputs using [libLISA operation semantics](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/ops.rs).

For dword and qword registers, the comparison adds 156,160 pairs from 69 synthesis rows. Twelve omit OF. The reader reduces each of the 57 other computations to a Boolean polynomial for every accepted masked count, including [byte order and sign extension](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/computation.rs). It requires exactly two linear terms and no constant or nonlinear terms. It verifies register and immediate field locations and valid mappings before applying the expression.

An absent OF output is distinct from an output that lacks a computation. The model [writes only the listed outputs](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/encoding/dataflows/mod.rs) and [removes identity assignments](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/encoding/mod.rs). A missing computation on a listed OF target fails the comparison.

The [Rust comparison](tests/measured_flags.rs) checks the recovered terms for every candidate. A [separate offline test](tests/rotate_flags.rs) rotates the input and carry one step at a time for every masked count. These checks do not execute the decoded instructions.

## Register rotates by CL

For D2 and D3 with a canonical register destination, supply the original
count byte in `FlagInputs::cl` or `flags_for`. When CL is unknown there is
no OF refinement. The count exclusions for zero, one and full carry rings
are the same as for the immediate forms.

For the two Ryzen targets and the i9 E-core, the measured OF expressions
use the final step of the rotation. The i9 P-core and Xeon targets use the
first step for all four operations. For example, `D2 C0` rotates AL left by
CL. With CL equal to 2 the E-core expression reads AL bits 5 and 6. The
P-core expression reads AL bits 6 and 7. The immediate form on this P-core
preserves the incoming OF instead. A processor profile applies to the
encoding form as well as the operation.

When the destination is CL, ECX or RCX, the supplied CL fixes the low eight
operand bits. The query substitutes them, including the upper bits ignored
by count masking. For `48 D3 C9` (ROR RCX, CL) with CL equal to 3, the
E-core rule selects bits 2 and 1 and reports OF set. The P-core rule still
needs bit 63 and inverts it using bit 0. CH is a separate byte.

The following counts are separate from the [immediate and other encoding
counts](#published-model-data). A case includes a profile, instruction and
full count byte. All 20 byte, 16 dword and 16 qword register destinations
participate. The two incomplete expressions are included in the row count.

| Profile | Synthesis rows | Cases with OF evidence | Gaps |
|---|---:|---:|---:|
| Ryzen 3900X | 32 | 49,472 | 0 |
| Ryzen 7700X | 29 | 45,008 | 4,464 |
| i9-13900 E | 32 | 48,608 | 864 |
| i9-13900 P | 32 | 49,472 | 0 |
| Xeon Silver 4110 | 32 | 49,472 | 0 |
| Total | 157 | 242,032 | 5,328 |

* On Ryzen 7700X no eligible rows cover ROL, ROR and RCL of RCX by CL.
  RCR r64, CL has no OF computation at zero-based index 107,289. RCR RCX, CL
  has its own complete row at index 115,128.
* On i9-13900 E, index 93,042 has no OF computation for RCR on AL, CL,
  DL and BL. High bytes and the REX byte registers have separate rows.

The [optional comparison](tests/rotate_cl.py) evaluates the archived
[128-bit operations](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/semantics/default/ops.rs)
as reduced ordered binary decision diagrams. For each masked count the
unconstrained input bits, including incoming OF and CF, remain symbolic.
Rebuilding the complete diagram from the extracted XOR proves the result
has no additional dependencies in that model. The checker then substitutes
the actual CL byte for overlapping registers and compares the expression
with the Rust query for all 256 counts in scope. All gaps must yield no
observation. These data say nothing about 16-bit operands, memory, APX,
noncanonical prefixes or other processors.

## Reproducing the comparison

Run these checks from the root of the source archive. The Rust tests in `backends/x86/tests/measured_flags.rs` require only Cargo. They include excluded forms, invalid LOCKs, disabled features, all prior-status combinations for selected divisions and every imm8 count for sampled single and double shifts.

```sh
cargo test -p varcha-x86 --all-features --test measured_flags
```

For the independent archive check, obtain `semantics.7z` from the [published libLISA download](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/README.md#using-the-semantics). The [OSF dataset](https://osf.io/2hfq9/?view_only=a9fb6f0d639b46a287b0ade9f293b249) lists the archive SHA-256 as `da83bdac3f3ba4cb9e86335896d24f7fefa27b6b0f5cb7b1d14545e079753ff9`. Set `LIBLISA_ARCHIVE` to its local path. The optional test uses Python 3.11+ and 7-Zip, found by default as `python` and `7z`. Set `PYTHON` and `LIBLISA_7Z` to override those commands.

```sh
cargo test -p varcha-x86 --all-features --release --test measured_flags liblisa_archive -- --ignored --nocapture
```

The independent reader in `backends/x86/tests/liblisa.py` checks the hash and streams the five members without writing out the 8.36 GB of JSON. It matches encoding bits and part mappings, excludes marked errors and external inputs, and reads the [six RFlags bytes](https://github.com/libLISA/liblisa/blob/aa9caa700ab0fdcdd2a72013d0e792813d0309b8/liblisa/src/arch/x64/mod.rs#L154-L158) in CF, PF, AF, ZF, SF, OF order. A flag absent from the model's output set is preserved. A present output with no computation yields no constant. For memory operands the comparison requires an exact data-access width and a zero address offset. Broader matching rows must agree on the flags. Only width-matched rows contribute to the synthesis row counts.

The reader checks unmodified bits, direct constants, result parity and the input-bit terms for register rotates. It rejects missing or conflicting evidence for each claimed bit. The Rust test decodes every candidate and compares the returned masks and overflow expression while checking that the architectural result is unchanged. For the documented gaps the reader verifies the missing evidence and the Rust test requires no refinement.
