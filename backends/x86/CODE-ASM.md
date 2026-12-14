# x86 typed assembly compatibility

The pinned [iced Rust assembler](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/rust/iced-x86/src/code_asm) exposes **2,280** public methods in `fn_asm_pub.rs`. All 2,280 have a positive reference case in the comparison. **2,279** have at least one independently decoded output. The remaining method, `zero_bytes`, emits nothing. The comparison uses Varcha's [scalar](SCALAR-SELECT.md) and [vector](VECTOR-SELECT.md) selectors, explicit builders and the fixed-storage assembler. The Rust APIs have different call signatures.

## Spelling and selection

| Public methods | Interpretation |
|---:|---|
| 1,767 | Canonical scalar or vector catalog name, including nine opcode-qualified reserved NOPs |
| 356 | Comparison predicate or carry-less multiply selector in the name |
| 40 | Explicit vector source length |
| 58 | Alternate conditions for branches, conditional moves, SETcc, CMPccXADD and LOOP |
| 35 | Rust keyword escapes or numbered arities |
| 11 | WAIT followed by one non-waiting x87 instruction |
| 6 | Cyrix or PadLock/GMI spellings |
| 4 | Explicit PUSHF or POPF widths |
| 2 | SAL and LOADALL aliases |
| 1 | Empty data marker |

Catalog discovery enumerates 791 scalar selector names and 1,344 vector names. The alias lookup leaves the numeric form IDs intact. Lookup accepts ASCII case variants. For example, `cmovz` selects `cmove`, `cmpnlexadd` selects `cmpgxadd`, and `loopnz` selects `loopne`. The APX source-condition space used by CCMP and CTEST has different assignments.

```rust
use varcha_core::Operand;
use varcha_x86::{DEFAULT, Register, VectorMnemonic, VectorOptions, select_vector};

fn example() -> Result<(), varcha_core::Error> {
    let op = VectorMnemonic::named("vcmpeq_osps")?;
    assert_eq!((op.name(), op.implicit_immediate()), ("vcmpps", Some(16)));
    let regs = [Register::xmm(2)?, Register::xmm(3)?, Register::xmm(4)?];
    let i = select_vector(DEFAULT, op, &regs.map(Register::operand), VectorOptions::default())?;
    assert_eq!(i.operands()[3], Operand::Imm(16));
    Ok(())
}
```

* Both `VectorMnemonic::named` and `VectorIndex::named` use the [same predicate rules](src/vector_select/alias.rs). Legacy FP comparisons take the first eight predicates. VCMP uses the 32 predicates in control-byte order. VPCMP and AMD VPCOM each have eight with different meanings. PCLMULQDQ and VPCLMULQDQ take bits 0 and 4 for the two input halves. Canonical names such as `vpcmpeqb` take precedence. An explicit control supplied in addition to the name's constant fails.
* The `x`, `y` and `z` suffixes on the supported narrowing conversions and VFPCLASS forms constrain the source to 128, 256 or 512 bits. For instance `vcvtpd2psy` with a 64-bit broadcast source selects four input doubles. An incompatible `VectorOptions.bits` fails. `vcvtps2phx` retains its existing canonical meaning, and `vcvtps2phxy` specifies a 256-bit source for that instruction.
* The resulting instruction contains its actual operands, including the control byte. Edit them with `exact` or construct another spelling using `from_code`. Vector `Operand::Signed` controls must fit i8 and become the corresponding unsigned byte. Use `Operand::Imm` for values 128 through 255. The scalar assembly rules still require unsigned immediates for instructions such as INT.
* `push_flags(p, bits)` and `pop_flags(p, bits)` take 16 in any mode, 32 in legacy modes or 64 in long mode. The unqualified scalar selectors keep their native default. `retf(p, bits, release)` selects the desired far-return width. Use `lcall` and `ljmp` for far memory transfers.
* `mov_moffs(p, dst, src, address_bits)` selects an explicit A0–A3 displacement-only accumulator transfer. Pass the address as the bit pattern in `Memory.displacement`. In long mode, `mov` automatically uses moffs when an accumulator transfer would exceed the sign-extended disp32 range. Ordinary encodable ModRM operands and PC-relative targets retain their previous behavior.
* The selector preserves the same-width 16-bit MOVSX and MOVZX forms and the 16- and 32-bit MOVSXD forms in long mode. These uncommon encodings round-trip in the pinned fork. LLVM MC 21.1 rejects those same-width Intel spellings, so they are excluded from the LLVM syntax comparison.
* `reserved_nop(p, byte, dest, src)` accepts second opcode byte 0D or 18–1F only under `FORCE_RESERVED_NOP`. The comparison also requires the corresponding [qualified selector](SCALAR-SELECT.md#opcode-qualified-selectors) to return the same result. Qualified selection additionally supports spellings reserved by the ordinary profile and checks for conflicting prefetch, bounds or control assignments. Cyrix-specific selectors `pmulhrw_cyrix` and `smint_0f7e` use their corresponding dialect switches.
* The comparison translates four fork-specific vendor names by physical encoding. `ccs_hash`, `ccs_encrypt`, `xsha512_alt` and `xstore_alt` correspond to Varcha's `sm3`, `sm4`, `xsha384` and `xrng2`. This checks bytes and selector identity only. Interpretation on a particular chip is a separate question.

## Independent comparison

The [optional client](../../benchmarks/comparison/src/bin/check_codeasm.rs) reads the three pinned test files as data. The [input adapter](../../benchmarks/comparison/src/bin/codeasm/input.rs) parses Intel-order argument lists, register classes, immediates, memory, mask and broadcast markers, prefix preferences and decoder dialects. The [oracle](../../benchmarks/comparison/src/bin/codeasm/oracle.rs) decodes newly emitted bytes through iced and checks length, code, explicit registers, address components, immediate bit patterns, targets, masks and broadcasts. For the 77 specialized string and mask-move constructors there is no literal Code in the source. These use mnemonic, address mode and explicit register checks. The comparator does not build the external code assembler or execute instructions.

| Generated requests | 16 | 32 | 64 | Total |
|---|---:|---:|---:|---:|
| Direct typed selection after spelling and API translation | 10,247 | 10,237 | 10,932 | 31,416 |
| Supplied width for unspecified `ptr` | 309 | 309 | 361 | 979 |
| Replaced a fixture memory-size hint with the actual width | 780 | 791 | 809 | 2,380 |
| Supplied explicit length on an ambiguous broadcast | 23 | 23 | 23 | 69 |
| Supplied unsigned byte pattern for a scalar signed literal | 24 | 24 | 20 | 68 |
| Verified equivalent code choices | 44 | 44 | 58 | 146 |
| Waiting x87 pairs | 12 | 12 | 10 | 34 |
| Empty markers | 1 | 1 | 1 | 3 |
| Deliberate refusals | 3 | 2 | 1 | 6 |
| **Positive requests** | **11,443** | **11,443** | **12,215** | **35,101** |
| **Negative requests rejected** | **187** | **191** | **186** | **564** |

* The 35,092 positive emissions include the 34 WAIT pairs. The rows are mutually exclusive. If a positive operand list fails, the adapter can use the expected code's memory size, broadcast element width or source length. For example, the fork sometimes supplies `xmmword_ptr` for an m32 operand or `dword_bcst` for a 64-bit lane. Varcha requires exact widths. The length and WAIT rows can also require memory-size adaptation. No expected code ID is passed to the selector.
* 140 SAL requests use SHL's /4 group instead of the fork's /6 (choose [sal_r6](SCALAR-SELECT.md#alternate-immediate-and-shift-encodings) for /6), four ARPL requests use the native register-field width for the same selectors and two 64-bit EVEX VMOVQ operations use an equivalent memory form. These alternatives have narrow, explicit checks. This test is about operand selection. The [encoder comparison](ENCODER.md) separately tests canonical byte equality.
* Four requests use reserved TR1 and two use MONTMUL with a non-32-bit address size. The [deliberate exclusions test](tests/codeasm.rs) confirms structural availability is false, and checked assembly fails. All negative requests are tested without width or literal repairs, with MPX enabled on its rows. Four negatives in `instr64.rs` explicitly request mode 32. The table counts the mode passed to the assembler.
* The 420 generated branch requests include 211 label references and 209 numeric requests. Four JMPE examples encode raw CS offsets, including two with the literal label ID. They never enter PC-relative layout. For the other 209 labels the client checks a bound label and an additional forward reference through the fixed-storage assembler. For 207 numeric destinations it verifies the preferred form in range, then uses direct layout at address zero and checks the final destination and both edges of any counted expansion.
* Six additional handwritten XBEGIN requests in `tests/mod.rs` cover label and numeric targets in all three modes. The comparison checks the original width and repeats the layout checks. The [facade tests](../../crates/disasm/tests/selector.rs) include unbound labels, invalid statements and buffer failures. Coverage here is limited to the pinned public method surface and tested requests. It does not imply Rust source compatibility, every possible overload or full assembler-helper parity.

Run from the Varcha workspace with the pinned sibling checkout. The optional comparison workspace uses its existing path dependencies.

```powershell
cargo test --frozen -p varcha-x86 --features asm --test codeasm
cargo test --frozen -p varcha-x86 --features asm --test codeasm -- --include-ignored
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features codeasm-check --bin check_codeasm -- ../iced/src/rust/iced-x86/src/code_asm --details > target/codeasm.tsv
```

The second command includes the [17 literal Intel sources](tests/codeasm.rs) checked against LLVM MC 21.1.0 on PATH. The final command writes a per-case TSV and prints summaries to stderr. Omit `--details` for the summary alone.

## Every form by name

The [assembly ledger](ASSEMBLY.psv) has one row for each of the 17,416 form IDs that `forms` lists for the eleven dialect profiles, as the [effects ledger](EFFECTS.psv) does. Each row records how a caller reaches the form without its numeric ID. The representative from `representative` supplies the operands, as in the [metadata round trip](OPINFO.md#every-form-encodes-and-decodes-back). A request uses `select`, `select_vector` or `select_knc` with the display name or one of its [opcode-qualified selectors](SCALAR-SELECT.md#opcode-qualified-selectors). It may add explicit options: scalar `Modifiers` recovered from the representative by `Modifiers::of`, plus `FULL_IMMEDIATE` or `EVEX`, or vector `VectorOptions` with the prefix family and width. It may also vary the operands: a wider immediate, or an APX register (R16–R31) or upper vector register in one operand. The search order prefers plain requests, then options, qualified selectors and operand variants. Accumulator moves with a displacement-only address use `mov_moffs`.

| Mode | Plain name | Name with options | Qualified selector | Operand variant | `mov_moffs` | Layout widening | Exact only | Forms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 16 | 3,907 | 567 | 68 | 0 | 6 | 0 | 50 | 4,598 |
| 32 | 3,906 | 567 | 68 | 0 | 6 | 0 | 50 | 4,597 |
| 64 | 5,793 | 806 | 182 | 940 | 8 | 2 | 490 | 8,221 |

The plain column includes the 215 named Knights Corner forms. Layout widening covers the near JKZD and JKNZD forms. `select_knc` takes the short branch, which the block layout widens for a distant label. No form is missing. A form is exact-only for one of three checked reasons.

| Reason | 16 | 32 | 64 | Meaning |
|---|---:|---:|---:|---|
| `alias` | 50 | 50 | 159 | The same name and operands select an equivalent instruction under another ID: the undocumented x87 register duplicates, fence ModRM.rm variants, reserved PREFETCH groups, F2 WBINVD and VMGEXIT, explicitly sized NOPs, the dword ARPL spelling, reversed register moves with equal length, the 0F 3A 15 PEXTRW register form and the TEST /1 encodings of CTEST. |
| `rex2` | 0 | 0 | 293 | A REX2 prefix that extends no register. The same form without it is selectable and decodes to the same operands. |
| `unnamed` | 0 | 0 | 38 | Knights Corner selectors published without a mnemonic. Build them with `KncForm::build` or `from_code`. |

The [ledger test](../../crates/disasm/tests/x86_assembly_ledger.rs) replays each recorded request on its representative, encodes and decodes the result and requires the same form ID. For an exact-only row it recomputes the reason: the REX2-free sibling must be selectable and equivalent, or the first request by the same name must select an equivalent instruction. Every row is then emitted through the typed block assembler (`emit`, `emit_vector`, `emit_knc` or `exact`), laid out at the representative's address and decoded again. Each scalar representative is also rebuilt with [`Mnemonic::of` and `Modifiers::of`](SCALAR-SELECT.md#rebuilding-a-decoded-instruction) and must decode to an equivalent instruction. The ignored release-mode sweep enumerates `forms` for every dialect, repeats the search and requires the same ledger. Set `VARCHA_BLESS` to a path to write a regenerated ledger. The ledger checks reachability and round trips. It does not establish that a selected encoding is the one another assembler prefers.

```powershell
cargo test --frozen -p varcha --all-features --test x86_assembly_ledger
cargo test --frozen -p varcha --all-features --release --test x86_assembly_ledger -- --ignored
```

The Rust `x86::Assembler` emits scalar names with `emit`, vector names with `emit_vector` and Knights Corner names with `emit_knc`. `reference` binds a label to a direct branch target, IP-relative memory, an absolute memory address, an address immediate or a far pointer offset, and `emit_reference` selects a scalar form by name and binds one of its operands, as in `mov eax, offset label` or `jmp far 0x1234:label`. The [relocation kinds](BLOCKS.md#relocation-kinds) of the block layout and the [rules for absolute addresses](BLOCKS.md#binding-an-absolute-address) are listed separately.

## Installed clients

The C API adds explicit-width `va_x86_push_flags`, `va_x86_pop_flags`, `va_x86_retf`, `va_x86_mov_moffs` and `va_x86_reserved_nop`. Pass a null release pointer to omit the RETF immediate. Passing a pointer to zero retains the immediate. C++17 exposes these constructors in `varcha::x86`. Python uses the corresponding `x86_` names and `None` for an omitted immediate. The `zero_bytes()` assembler methods in C++17 and Python create a zero-length data item. It keeps its mapping and leaves the next address unchanged.

Use `va_x86_vector_lookup`, `x86::vector_lookup` or Python's `x86_vector_candidates` and `x86_vector_implicit_immediate` for a predicate or source-width alias. The lookup returns canonical candidates with the width restriction already applied. In C, `VA_X86_NO_CONTROL` distinguishes a missing implicit control from the valid value zero. Catalog enumeration continues to list canonical names only. For example, `x86_select_vector("vcmpeq_osps", x, y, z)` chooses `vcmpps` with control 16 and retains that operand for editing. [Python regression cases](../../bindings/python/tests/test_codeasm.py) cover the option combinations.

The optional [Python](../../tools/check_codeasm.py) and [C++17](../../benchmarks/comparison/check_codeasm.cpp) replays use the installed C ABI. First run the Rust reference checker with `--requests`. It writes the translated typed arguments and expected outcomes for all 35,671 requests, including six manual XBEGIN rows. Each client compares 35,098 emissions by code, modifiers and bytes, checks three empty mappings and requires 570 refusals by error class. Branch targets in this replay are absolute. The Rust checker separately exercises label binding and checks the emitted instructions against iced. These files are local test data. The product build does not use them.

Run from the root with an installed matching wheel, an unpacked SDK and the x64 Visual Studio developer shell. Use PowerShell 7 or a shell preserving UTF-8 output. Set `$sdk` to the unpacked SDK root.

```powershell
cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml --features codeasm-check --bin check_codeasm -- ../iced/src/rust/iced-x86/src/code_asm --requests > target/requests.tsv
python -I -B tools/check_codeasm.py target/requests.tsv
cl /std:c++17 /EHsc /O2 /I"$sdk/include" benchmarks/comparison/check_codeasm.cpp /Fotarget/check_codeasm.obj /Fetarget/check_codeasm.exe /link "$sdk/lib/varcha.dll.lib"
$env:PATH = "$sdk/bin;$env:PATH"
target/check_codeasm.exe target/requests.tsv
```
