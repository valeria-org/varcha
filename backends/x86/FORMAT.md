# x86 listings and assembler checks

The default listing uses Intel operand order. `Syntax::Fast` uses compact separators, hexadecimal suffixes and a shortened memory expression. GAS reverses most operand lists, adds register and immediate sigils, and identifies memory widths with mnemonic suffixes where needed. NASM places the segment inside the memory expression and uses [NASM size keywords](https://www.nasm.us/doc/nasm03.html). MASM follows [Microsoft's BCST and rounding syntax](https://learn.microsoft.com/en-us/cpp/assembler/masm/instruction-format). Immediate-bearing forms such as VGETMANTPS attach MASM rounding after the immediate. Use `render` for UTF-8 token spans, radix controls and symbol resolution. Each operand number refers to the underlying instruction even when a style reorders operands.

`format` and `render` produce listings. To keep redundant prefixes, ignored fields, branch widths and noncanonical selections, replay unchanged bytes. Use typed construction and encoding for edits. An unencodable structural record can still have a listing. For example, an EVEX zeroing bit with no selected mask remains visible on a recognized vector form. Availability and the invalid-encoding modifier report the conflict.

## Options

`format_with` and `render_with` take a `FormatOptions`. `FormatOptions::new(syntax)` reproduces `format(i, syntax, ..)` exactly, and `FormatOptions::from_printing` reproduces `render` with the shared `printing::Options`. `render_with` keeps the printer's spans, operand slots and resolver and ignores its syntax, radix, case and alias settings. Every field is public, so a variation reads `FormatOptions { use_pseudo_ops: true, ..FormatOptions::new(Syntax::Intel) }`. Option strings are borrowed and nothing allocates.

The table maps each field of iced's `FormatterOptions` (iced 1.21, `fmt_opts.rs`) and `FastFormatterOptions` to Varcha. Defaults are listed for Intel, MASM, NASM, GAS and Fast. Where Varcha's default differs from iced's, Varcha keeps its earlier listing. [The option tests](tests/format_options.rs) fix one listing per field and check that the spans of `render_with` cover the text.

| iced option | Varcha field | Varcha default | iced default | Notes |
|---|---|---|---|---|
| `uppercase_prefixes` | `uppercase_prefixes` | off | off | `rep`, `lock`, `data16`, `notrack`, `{evex}` and the other prefix tokens |
| `uppercase_mnemonics` | `uppercase_mnemonics` | off | off | Also MASM `db` |
| `uppercase_registers` | `uppercase_registers` | off | off | Includes opmasks, segments and `rip` |
| `uppercase_keywords` | `uppercase_keywords` | off | off | `ptr` and size names, `bcst`, `far`, `short`, `near`, `rel` |
| `uppercase_decorators` | `uppercase_decorators` | off | off | `{z}`, rounding, `{1toN}`, MVEX and `{dfv=}` decorators. Opmasks follow registers. |
| `uppercase_all` | `uppercase_all()` | | off | Sets the five fields above. Numbers keep their spelling. |
| `first_operand_char_index` | `first_operand_char_index` | 0 | 0 | Column of the first operand, counted from the first prefix |
| `tab_size` | `tab_size` | 0 | 0 | Tabs instead of spaces for that padding |
| `space_after_operand_separator` | `space_after_operand_separator` | on, Fast off | off | Also before a trailing rounding decorator |
| `space_after_memory_bracket` | `space_after_memory_bracket` | off | off | GAS: inside the parentheses |
| `space_between_memory_add_operators` | `space_between_memory_add_operators` | on, Fast off | off | |
| `space_between_memory_mul_operators` | `space_between_memory_mul_operators` | off | off | |
| `scale_before_index` | `scale_before_index` | off | off | |
| `always_show_scale` | `always_show_scale` | GAS on, others off | off | Without it Intel styles still show `*1` where it separates an index from a base. GAS spells `,1` by default. |
| `always_show_segment_register` | `always_show_segment_register` | off | off | DS, SS for RSP or RBP bases, ES for string destinations. For reading: assemblers emit the explicit prefix. |
| `show_zero_displacements` | `show_zero_displacements` | off | off | |
| `hex_prefix`, `hex_suffix`, `hex_digit_group_size` | `hex: Affixes` | `0x`, MASM and Fast suffix `h`, group 4 | suffix `h` (GAS `0x`), 4 | |
| `decimal_prefix`, `decimal_suffix`, `decimal_digit_group_size` | `decimal: Affixes` | none, 3 | none, 3 | |
| `octal_prefix`, `octal_suffix`, `octal_digit_group_size` | `octal: Affixes` | `0`, NASM `0o`, MASM and Fast suffix `o`, 4 | suffix `o` (GAS `0`), 4 | A prefix of `0` adds a leading zero only when needed, as in iced |
| `binary_prefix`, `binary_suffix`, `binary_digit_group_size` | `binary: Affixes` | `0b`, MASM and Fast suffix `b`, 4 | suffix `b` (GAS `0b`), 4 | |
| `digit_separator` | `digit_separator` | empty | empty | Grouping only applies with a separator |
| `leading_zeros` | `leading_zeros` | off | off | Pads to the encoded immediate width, or the operation width for a sign-extended field |
| `uppercase_hex` | `uppercase_hex` | off, Fast on | on | |
| `small_hex_numbers_in_decimal` | `small_hex_numbers_in_decimal` | on, Fast off | on | 0 to 9 use the decimal affixes |
| `add_leading_zero_to_hex_numbers` | `add_leading_zero_to_hex_numbers` | MASM and Fast on | on | Only without a hex prefix |
| `number_base` | `number_base: NumberBase` | hexadecimal | hexadecimal | Covers immediates, displacements, addresses and symbol addends. MASM `db` bytes keep `0NNh`. |
| `branch_leading_zeros` | `branch_leading_zeros` | off | on | Pads branch targets to the address width |
| `signed_immediate_operands` | `immediates: Immediates` | `Natural`, Fast `Unsigned` | off | `Signed` reads every field as two's complement of its encoded width (iced `true`). `Unsigned` masks sign-extended values to the operation width (iced `false`). `Natural` keeps the decoder's distinction. |
| `signed_memory_displacements` | `signed_memory_displacements` | on | on | Off wraps at the address width |
| `displacement_leading_zeros` | `displacement_leading_zeros` | off | off | Pads to the encoded displacement width |
| `memory_size_options` | `memory_size: MemorySize` | `Always`, Fast `Default` | `Default` | See below |
| `rip_relative_addresses` | `rip_relative_addresses` | Intel, MASM and GAS on, NASM and Fast off | off | NASM shows `rel` with the target when off |
| `show_branch_size` | `show_branch_size` | off | on | As iced: `short` on 8-bit JMP and Jcc, MASM `near ptr` on wider JMP and Jcc, NASM `near` on wider Jcc. GAS and Fast show none. |
| `use_pseudo_ops` | `use_pseudo_ops` | off | on | CMPPS/PD/SS/SD, VCMP including PH and SH, PCLMULQDQ, VPCOM, VPCMP and Knights Corner compares, and bare `faddp` and `fxch` style x87 forms. VPCMP immediates 3 and 7 stay numeric because LLVM MC has no alias for them. |
| `show_symbol_address` | `show_symbol_address` | off | off | `call target (0x1005)` |
| `gas_naked_registers` | `gas_naked_registers` | off | off | For reading or `.att_syntax noprefix` in GNU as. LLVM MC rejects it. |
| `gas_show_mnemonic_size_suffix` | `gas_show_mnemonic_size_suffix` | off | off | Adds a suffix to integer operations that GNU as and LLVM accept with one. System, cache and state operations keep their name. |
| `gas_space_after_memory_operand_comma` | `gas_space_after_memory_operand_comma` | off | off | |
| `masm_add_ds_prefix32` | `masm_add_ds_prefix32` | off | on | ML 14.51 treats a bracketed constant as memory without `ds:`. ML64 rejects `ds:` in 64-bit code, so the option applies to 16- and 32-bit code only. |
| `masm_symbol_displ_in_brackets` | `masm_symbol_displ_in_brackets` | on | on | `[sym]` or `sym` |
| `masm_displ_in_brackets` | `masm_displ_in_brackets` | on | on | `[rcx+10h]` or `10h[rcx]` |
| `nasm_show_sign_extended_immediate_size` | `nasm_show_sign_extended_immediate_size` | off | off | `or rdx, byte -0x5b` |
| `prefer_st0` | `prefer_st0` | off, Fast on | off | |
| `show_useless_prefixes` | `show_useless_prefixes` | off | off | Adds segment and address-size prefixes that reach no operand. Varcha always shows recorded REP, REPNE and other prefixes that change the bytes, so a listing reassembles to the same encoding. |
| `cc_b` to `cc_g` | `conditions: Conditions` | `b`, `ae`, `e`, `ne`, `be`, `a`, `p`, `np`, `l`, `ge`, `le`, `g` | same | Jcc, SETcc, CMOVcc, LOOPE/LOOPNE, REPE/REPNE, CMPccXADD and the APX conditional forms |
| Fast `always_show_memory_size` | `memory_size: MemorySize::Always` | | off | |
| Fast `use_hex_prefix` | `hex: Affixes::new("0x", "", 4)` | | off | |
| none | `no_aliases` | off | | Varcha's GPR width and Fast predicate aliases |
| none | `decimal_symbol_addends` | on, Fast off | | Symbol addends in decimal under the hexadecimal base, as `render` always did |

iced's `FormatterOptionsProvider`, a callback that changes options per operand, has no counterpart. Symbol resolution and span classification are the shared `Printer` resolver and token roles, which `render_with` supports with every option.

Memory sizes: `Always` keeps every width except forms whose operation fixes it, such as LEA, descriptor tables, AMX tiles and Key Locker handles. `Default` also omits the width when another explicit register operand has the same width, the form has no other source length and no broadcast applies. Shift and rotate counts in CL, and the sources of CRC32, PTWRITE, MOVZX and MOVSX, do not count. GNU as rejects `movzx bx, [rax]`, which could read a byte or a word. `Minimal` additionally omits it beside any vector or GPR register of at least 128 bits. `Never` keeps only broadcast keywords. For Fast, `Default` is Fast's compact rule and `Always` shows every width. GAS ignores this setting.

### Option reassembly

[`format_reassemble`](../../benchmarks/c4/src/bin/format_reassemble.rs) lists every distinct non-relative instruction once per option and compares the assembled bytes. Relative branches and RIP-relative operands need a layout and are skipped. An option passes when it reproduces exactly the instructions that the default listing of the same syntax reproduces and introduces no rejection. On the four streams (50,415 distinct instructions) LLVM MC 21.1, ML64 14.51.36260 and GNU as 2.47.20260726 (the MSYS2 mingw-w64 binutils build used for the [assembly checks](#gas-memory-and-address-widths)) gave:

| Option | LLVM MC Intel | LLVM MC AT&T | ML64 | GNU as Intel and AT&T |
|---|---|---|---|---|
| Default listing | 50,399 exact, 16 alternative encodings | same | 47,858 exact, 2,550 alternative encodings, 7 rejected | 50,399 exact, 16 alternative encodings |
| `uppercase_all` | 16 LOCK listings rejected | 16 rejected | pass | pass |
| Upper-case mnemonics, registers and keywords | 16 LOCK listings rejected | 16 rejected | pass | pass |
| `uppercase_hex`, `number_base` decimal and octal, `small_hex_numbers_in_decimal` off, `leading_zeros`, all spacing options, `scale_before_index`, `always_show_scale` on and off, `show_zero_displacements`, `memory_size` `Default`, `signed_memory_displacements` off, `immediates` `Signed`, `first_operand_char_index` with and without tabs, `use_pseudo_ops`, `prefer_st0`, alternative `conditions`, `show_useless_prefixes` | pass | pass | pass | pass |
| `number_base` binary | pass | pass | rejected: ML64 refuses binary literals wider than 32 bits | pass |
| hex suffix `h` | rejected | rejected | default spelling | rejected in both syntaxes (38,742) |
| `immediates` `Unsigned` | pass | pass | 39 sign-extended immediates become wider encodings | pass |
| `always_show_segment_register` | 28,882 gain a 3E prefix | 28,882 gain a 3E prefix | rejected in 64-bit code | pass: GNU as omits the default segment |
| `gas_naked_registers` | | rejected | | pass with `.att_syntax noprefix` |
| `gas_show_mnemonic_size_suffix`, `gas_space_after_memory_operand_comma` | | pass | | pass |
| `masm_displ_in_brackets` off | | | pass | |

With `--xed`, LLVM MC also assembled the 64,341 further distinct 64-bit XED witness inputs. The default Intel listing reproduced 100,981 of all 114,756 inputs exactly, AT&T 101,283 (101,225 before the AT&T vector-length suffixes of narrowing conversions). Every option in the pass rows again matched the default listing, except that `immediates` `Unsigned` widens one Intel `data16 push`. LLVM MC 21 accepts upper-case mnemonics, registers and keywords, but not a mnemonic that follows a prefix (2,960 XED inputs after LOCK, REP, XACQUIRE, `{evex}`, `{nf}` and others), nor any upper-case prefix or decorator such as `{EVEX}`, `{Z}` or `{SAE}` (6,514 more with `uppercase_all`). It also rejects MASM-style number suffixes in Intel syntax.

With `--xed`, GNU as reproduced 101,353 of the 114,756 inputs exactly in Intel syntax and 101,552 in AT&T. It accepts upper-case mnemonics, registers, keywords and prefixes, but rejects upper-case decorators such as `{SAE}` and `{RD-SAE}` (6,700 inputs with `uppercase_all`). Every other pass-row option matched the default listing except: `immediates` `Signed` (2,908 negative imm8 operands such as `palignr mm1, mm5, -0x5b`, rejected in both syntaxes), Intel `signed_memory_displacements` off (64 base-free VSIB displacements above 0x7fffffff), `show_useless_prefixes` (two `es` prefixes before an instruction without memory) and `always_show_segment_register`, which adds a 3E prefix to four EVEX MOVRS inputs. `memory_size` `Default` passes since MOVZX and MOVSX keep their width. GNU as 2.47 rejects the `h` suffix in Intel mode too, so that spelling is for MASM only. Run with `--gnu-as path/to/as --llvm-bin C:/LLVM21/bin`, which reads the labels of the GNU object with `llvm-nm`. NASM is not available on this host, so NASM listings, including `0o` and `near`, remain unverified.

### Comparison with iced's settings

`check_format --iced-settings` maps the settings of iced's own fixture factories onto these fields and compares the same 15,189 examples per style. The exact matches rise from 7,337 to 11,965 for Intel, from 7,591 to 12,173 for NASM, from 7,374 to 12,868 for MASM and from 679 to 11,886 for GAS. Fast stays at 15,004. The remaining differences are not options. They include decorator placement on rounding forms, MVEX decorator order, iced's `hint-taken` and `,pt` branch hints, Varcha's `{vex}` and `{evex}` prefixes, register width aliases, iced's `movabs` for immediates and a few rows of iced's miscellaneous fixtures, which use other settings.

## Packed records

`format_inst(inst, source, syntax, out)` and `format_inst_with` list an `x86::Inst` through its public accessors, without expanding it. `source` holds the record's encoded bytes, as for `Inst::to_instruction`, or is empty for an edited or constructed record. The text equals that of `format_with(&inst.to_instruction(profile, source), ..)` with the default profile in the record's mode. Without source bytes a PC-relative operand lists as in a constructed record, as `[rel 0x1017]`, and a MASM byte directive becomes `{unsupported}`. Options that read encoded field widths, such as `leading_zeros` or `show_branch_size`, decode the source under that profile. The MASM directive check compares the decoded source with the record apart from effects, so an expanded packed record, which carries none, lists the directive like the decoded record.

`Inst::mnemonic` rebuilds the name from the form ID, which takes 23 to 28 ns on the compiler streams. `InstFormatter` keeps the mnemonic, the plain-path decision and Fast's width rule of each listed form in a 1,024-entry table of about 40 KiB. The streams use 74 to about 300 forms, so a stream looks each form up once. All format functions accept any `fmt::Write` writer. With its default options, `Syntax::Fast` lists unprefixed instructions by writing compile-time validated pieces such as `,rax` or `,qword ptr [` straight to the writer. Other options and syntaxes build the line in a buffer. [`format_equal`](../../benchmarks/c4/src/bin/format_equal.rs) checks every packable record of the streams and XED witnesses (494,838) in all six syntaxes through `format_inst`, a reused `InstFormatter` and two option sets against the general record's text. See [C4 formatting](../../benchmarks/c4/README.md#formatting) for timings.

## Text comparison

[check_format](examples/check_format.rs) reads the [iced formatter corpus at eb021de](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Formatter). It checks 15,189 examples in each of five styles across 16, 32 and 64 bits, including the miscellaneous inputs. Every input must decode to its full span. Both formatting APIs must agree, emit no placeholder and return one mnemonic with contiguous nonempty token spans. The presentation column includes only additional matches after folding ASCII case and whitespace and dropping Varcha register sigils. Differences include alias choice, numeric style, operand widths and decorators. The table measures literal agreement with the selected iced settings. It cannot establish assembler or semantic equivalence.

| Style | iced setting | Exact | Presentation | Other |
|---|---|---:|---:|---:|
| Intel | MemAlways | 7,337 | 3,338 | 4,514 |
| NASM | MemAlways | 7,591 | 3,505 | 4,093 |
| MASM | MemAlways | 7,374 | 4,004 | 3,811 |
| GAS | ForceSuffix | 679 | 9,454 | 5,056 |
| Fast | Default | 15,004 | 0 | 185 |

Fast retains explicit address-size prefixes in 89 examples, distinguishes six immediate PUSH stack widths and disambiguates 40 broadcast widths. Other differences are 26 SAE placements, 16 vendor names, six Knights Corner compare predicates and two legacy names. A Knights Corner predicate without a defined comparison name keeps its numeric immediate. See [the focused cases](tests/fast_dialect.rs) and [Intel's coprocessor reference](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf).

## GAS memory and address widths

The [memory tests](tests/gas_memory.rs) distinguish the size of the operation from the address size. For example, `48 0F BA 20 5A` is `btq $0x5a, (%rax)`. Dropping the `q` makes LLVM MC choose the 32-bit operation. The same issue affects BTS, BTR and BTC with an immediate and a memory operand. A register index already spells the data width. In 16- and 32-bit modes, SGDT, SIDT, LGDT and LIDT use explicit `w` or `l` suffixes even though both forms transfer six bytes.

A narrowing conversion whose XMM destination does not name the source length carries the length in the mnemonic, as `vcvtpd2psx` and `vcvtpd2psy` do. This covers the AVX10.2 conversions VCVTPH2BF8, VCVTPH2HF8 and their saturating `s` forms (`x` and `y`, since a ZMM source has a YMM result) and VFPCLASSBF16 (`x`, `y` and `z`), which LLVM MC 21 spells the same way and reassembles exactly. The AVX10.3 conversions follow the same rule: VCVTBF162BF8, VCVTBF162HF8 and VCVTBF162UF8 with their `s` forms take `x` or `y`, and VCVTPS2BF8, VCVTPS2HF8, VCVTROPS2HF8 with their `s` forms and the FP4 and INT4 conversions VCVTPH2BF4S, VCVTPH2SNS, VCVTPH2UNS, VCVTBF162BF4S, VCVTBF162SNS and VCVTBF162UNS take `x`, `y` or `z`. LLVM MC 21 does not know these forms. A broadcast already names the length. The [differential fuzzer](../../fuzz/README.md) found the gap: each length of VCVTPH2BF8 printed `vcvtph2bf8 (%rax), %xmm0`, which LLVM MC rejects. The change altered 407 GAS listings of the XED witnesses in `format_equal` and nothing else, and [the focused tests](tests/format_vector_length.rs) check that every length of each form lists differently in all three modes.

For A0–A3 with a 64-bit offset, `movabs` preserves the full address independently of the data suffix. For instance, LLVM MC 21.1.0 reassembles `movabsl 0xf0debc9a78563412, %eax` with that full offset and truncates it to `0x78563412` for `movl`. An absolute address or a vector index without a base register also needs an explicit `addr16` or `addr32` when the address size changes. A scalar address register such as `%eax` or `%eip` conveys that choice directly.

[The assembly check](../../tools/check_x86_assembly.py) covers 7,168 bit tests (every imm8 on four operations across seven mode and width pairs), 16 table-register operations, 40 accumulator loads and stores, six indirect CALL/JMP cases and six base-free VSIB cases. The 7,236 inputs give distinct GAS listings within each mode. GNU as 2.47.20260726 reproduced all input bytes. LLVM MC 21.1.0 matched 7,209 exactly and used eight independently checked equivalent 32-bit absolute SIB encodings in 64-bit mode. The remaining 19 address overrides in legacy modes require GNU as for this check. LLVM rejects `addr32` in `.code16` and can emit a four-byte offset after `addr16` in `.code32`.

## Stack width on immediate PUSH

In 64-bit mode, `6A A5` and `66 6A A5` push the same signed value and move the stack pointer by eight and two bytes respectively. Their listings must be distinguishable. The override also matters for opcode 68h and for pushes constructed without any source bytes. The [stack tests](tests/stack_width.rs) compare selected and decoded operands across all three modes.

| Input bytes in 64-bit mode | Intel | AT&T | NASM | MASM |
|---|---|---|---|---|
| `6A A5` | `push -0x5b` | `pushq $-0x5b` | `push -0x5b` | `push -5bh` |
| `66 6A A5` | `data16 push -0x5b` | `pushw $-0x5b` | `push word -0x5b` | `pushw -5bh` |

The [assembly comparison](../../tools/check_x86_assembly.py) checks every imm8 and six full-width immediate values with and without the size prefix. Across the 1,572 cases, GNU as reassembled both Intel and AT&T renderings byte for byte. LLVM MC 21.1.0 reassembled the AT&T renderings, and ML64 reassembled the 524 long-mode MASM lines. Five dialects each preserved 524 distinct listings within each mode. The comparison does not invoke NASM.

LLVM MC 21.1.0 can emit an isolated `66` followed by a default-width immediate in Intel mode. For example, `data16 push 0x1234` in 64-bit mode produces `66 68 34 12 00 00` instead of `66 68 34 12`. When sending these instructions to LLVM MC, use AT&T syntax or the checked binary encoder.

## Independent assembly

[check_x86_assembly.py](../../tools/check_x86_assembly.py) takes all 4,363 EVEX rows without decoder options from the pinned 64-bit file. It assembles Varcha's own text and checks that all five styles distinguish vector lengths on this sample, ignoring byte directives for that test. The forced run adds the assembler's EVEX prefix keyword to instructions to prevent a shorter VEX selection. The final column counts a subset of the changed encodings whose Varcha listing also changes on decoding the assembler output.

| Assembler | Force EVEX | Exact bytes | Changed bytes | Rejected | Changed listing |
|---|---|---:|---:|---:|---:|
| LLVM MC 21.1.0 AT&T | no | 4,028 | 335 | 0 | 0 |
| LLVM MC 21.1.0 AT&T | yes | 4,278 | 85 | 0 | 0 |
| LLVM MC 21.1.0 Intel | no | 4,012 | 335 | 16 | 0 |
| LLVM MC 21.1.0 Intel | yes | 4,262 | 85 | 16 | 0 |
| LLVM MC Intel with 16 AT&T lines | no | 4,028 | 335 | 0 | 0 |
| LLVM MC Intel with 16 AT&T lines | yes | 4,278 | 85 | 0 | 0 |
| GNU as 2.47.20260726 Intel and AT&T, each | no | 4,028 | 335 | 0 | 0 |
| GNU as 2.47.20260726 Intel and AT&T, each | yes | 4,278 | 85 | 0 | 0 |
| ML64 14.51.36260 including 57 DB lines | no | 3,986 | 377 | 0 | 0 |
| ML64 14.51.36260 including 57 DB lines | yes | 4,228 | 135 | 0 | 0 |

Every changed encoding must decode exactly once and retain the same listing, operation, decorators, operands, flow, modeled effects and register and memory dependencies. Only the eight named GPR aliases below permit a width change. Feature requirements can still differ. The forced run accounts for 33 LL field differences, 14 W field differences, 36 register move or extraction alternatives and two VMOVQ memory alternatives. Without forcing, 275 shorter VEX encodings, 33 LL, four W and 23 register alternatives account for all 335 differences. ML64 additionally expands 50 forced and 42 unforced compressed displacements to disp32.

The GNU as AT&T parser rejects an added `{evex}` when the first operand starts with a rounding or SAE decorator. On those 187 lines the checker uses the original instruction, which already requires EVEX. All other forced GNU inputs include the prefix. GNU as and LLVM prefer different opcodes for forced memory VMOVQ. Both preserve the direction, address and data width.

### Register widths

The [pinned Intel XED patterns](https://github.com/intelxed/xed/tree/65b44abb914477fa25fbe78f0dcc6abd4d6586f1/datafiles) use GPR32 for these register forms regardless of W. The original form ID and GPR64 operand preserve W=1 for reconstruction. The ordinary listing uses the corresponding 32-bit name. Inserts and the VMOVW load consume only the low byte or word. Extracts and the VMOVW store clear the upper half of the same GPR. The checker verifies each read width and the zero-extension destination on every changed write. [Focused tests](tests/assembly_widths.rs) cover token indices, register edits and byte retention.

| Input | Default Intel listing |
|---|---|
| `62f1cd08c4d3a5` | `vpinsrw xmm2, xmm6, ebx, 0xa5` |
| `62f1fd08c5d3a5` | `vpextrw edx, xmm3, 0xa5` |
| `62f3fd0814d3a5` | `vpextrb ebx, xmm2, 0xa5` |
| `62f3fd0815d3a5` | `vpextrw ebx, xmm2, 0xa5` |
| `62f3fd0817d3a5` | `vextractps ebx, xmm2, 0xa5` |
| `62f3cd0820d3a5` | `vpinsrb xmm2, xmm6, ebx, 0xa5` |
| `62f5fd086ed3` | `vmovw xmm2, ebx` |
| `62f5fd087ed3` | `vmovw ebx, xmm2` |

LLVM MC narrows the first six 64-bit spellings on assembly. GNU as rejects the two 64-bit VMOVW spellings. The same alias policy covers legacy and VEX mask extraction, lane insertion and extraction, TPAUSE and UMWAIT. GNU as rejects 64-bit operands for the last two. ARPL uses 16-bit selectors in both legacy modes. LLVM rejects its 32-bit spelling. Eight additional controls verify those instructions in Intel and AT&T syntax. Fast and `no_aliases` retain the decoded widths. Use replay to retain ignored fields precisely.

### Intel prefetch syntax with LLVM

The 16 EVEX VGATHERPF and VSCATTERPF spellings put the mask on the indexed address. Both [GNU as](https://packages.msys2.org/packages/mingw-w64-x86_64-binutils) 2.47.20260726 and ML64 reproduced the 16 inputs exactly in Intel syntax, with and without forced EVEX. LLVM 21.1 [defines a leading braced mask for its Intel printer](https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/llvm/lib/Target/X86/X86InstrAVX512.td#L10378-L10385). Its [parser handles masks after operands](https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0/llvm/lib/Target/X86/AsmParser/X86AsmParser.cpp#L3578-L3582). It rejects even that printer's spelling.

To supply a mixed LLVM MC file, select `Syntax::Gas` for these EVEX prefetch operations only, and restore Intel mode immediately afterwards. The checker verifies the whole mixed file, including unchanged bytes on all neighboring lines. The renderer never switches dialects implicitly.

```asm
.att_syntax
vgatherpf0dps 4(%rcx,%zmm4,4){%k3}
.intel_syntax noprefix
```

### MASM byte directives

For affected 64-bit EVEX forms the MASM listing uses a [DB directive](https://learn.microsoft.com/en-us/cpp/assembler/masm/db) followed by the readable instruction in a comment. For example, ML64 emits a different opcode map for the ordinary spelling below, even with its EVEX prefix keyword.

```asm
db 062h, 0f5h, 0ceh, 008h, 07bh, 0d3h ; vcvtusi2sh xmm2, xmm6, rbx
```

The renderer independently decodes the complete source span and checks that it matches the record. A directive requires an available instruction with no relative reference. An unverified edit, construction without bytes or a relative operand on an affected form produces an explicit `{unsupported}` marker and a listing. Encode and decode a finalized edit to obtain checked bytes. Python's `normalized()` performs this step. Keep relative addresses symbolic until layout. The directive is a keyword, its hexadecimal literals are `Bytes` without operand indices, and the comment retains the mnemonic, register, displacement and other ordinary tokens. The selected radix affects the instruction text only.

The checker assembles both the directive and the plain instruction from its comment to verify each reason independently.

* Three [VCVTPS2PHX](https://www.felixcloutier.com/x86/vcvtps2phx) listings double the displacement under ML64. The instruction uses the full input vector as its tuple. ML64 can compress using half that scale, including when given a displacement originally encoded as disp32. A separate 795-case check covers every disp8 at three vector lengths plus 27 disp32 boundary cases. All 393 guarded addresses change under plain assembly. All 795 checked results preserve the address and operation.
* Two [VCVTUSI2SH](https://www.felixcloutier.com/x86/vcvtusi2sh) cases with a 64-bit input change to VCVTUSI2SS.
* ML64 rejects 52 other plain instructions. In 40 cases BCST alone cannot distinguish the source length. The comment retains the replication count that ML64 rejects. Omitting it previously let ML64 select a different vector length on 23 inputs. The other 12 involve packing broadcasts and four-source forms.
* With `no_aliases`, ML64 rejects five of the eight 64-bit GPR spellings above and narrows the other three. All 65 guarded literal listings are independently assembled and checked against the original bytes. The eight ordinary listings can be used after register edits and construction without source bytes.

Run the comparison from the repository root with a sibling iced checkout. The Python check uses a matching installed wheel and LLVM MC on PATH. Add `--ml64 path/to/ml64.exe` for the Microsoft checks and `--gnu-as path/to/as` for both GNU dialects. No object code is linked or executed.

```sh
cargo run --frozen -p varcha-x86 --all-features --example check_format -- ../iced/src/UnitTests/Intel/Formatter
cargo run --frozen -p varcha-x86 --all-features --example check_format -- ../iced/src/UnitTests/Intel/Formatter --iced-settings
cargo test --frozen -p varcha-x86 --features format,encode --test masm --test assembly_widths --test gas_memory --test format_options
cargo run --offline --release --manifest-path benchmarks/c4/Cargo.toml --bin format_reassemble -- target/inputs target/reassemble --llvm-mc llvm-mc --ml64 path/to/ml64.exe [--gnu-as path/to/as --llvm-bin C:/LLVM21/bin] [--xed target/xed-inventory/inputs.tsv]
cargo test --frozen -p varcha-x86 --all-features --test evex_inventory -- --ignored
python -m unittest discover -s bindings/python/tests -p test_x86_masm.py
python tools/check_x86_assembly.py ../iced/src/UnitTests/Intel/Formatter/InstructionInfos64.txt
```
