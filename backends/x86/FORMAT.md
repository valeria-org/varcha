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

`format_with_provider` and `render_with_provider` are the counterpart of iced's `FormatterOptionsProvider`, a callback that changes options per operand. See [per-operand options](#per-operand-options). Symbol resolution and span classification are the shared `Printer` resolver and token roles, which `render_with` supports with every option.

Memory sizes: `Always` keeps every width except forms whose operation fixes it, such as LEA, descriptor tables, AMX tiles and Key Locker handles. `Default` also omits the width when another explicit register operand has the same width, the form has no other source length and no broadcast applies. Shift and rotate counts in CL, and the sources of CRC32, PTWRITE, MOVZX and MOVSX, do not count. GNU as rejects `movzx bx, [rax]`, which could read a byte or a word. `Minimal` additionally omits it beside any vector or GPR register of at least 128 bits. `Never` keeps only broadcast keywords. For Fast, `Default` is Fast's compact rule and `Always` shows every width. GAS ignores this setting.

### Per-operand options

`format_with_provider(i, f, provider, out)` and `render_with_provider(i, f, provider, printer)` list `i` with the options `f` and ask an `OperandOptionsProvider` for the options of each operand that is not a register, just before the operand is written. The provider receives the record, the operand's slot in `i.operands()` and an `OperandOptions` that starts from `f`. The slot is the one that tokens report, also where GAS reverses the operands. Changes apply to that operand only. Any closure `FnMut(&Instruction, usize, &mut OperandOptions)` is a provider. Both functions take a `&mut dyn OperandOptionsProvider`, allocate nothing and need no `std`. A packed record lists through `Inst::to_instruction`. The bindings have no counterpart, as for the other Rust callbacks (see [PARITY.md](../../bindings/PARITY.md#formatting)).

| iced 1.21 | `OperandOptions` field | Notes |
|---|---|---|
| `NumberFormattingOptions::number_base` | `number_base` | |
| `prefix`, `suffix`, `digit_group_size` | `hex`, `decimal`, `octal`, `binary` | iced carries the affixes of the selected base only, so an iced provider that changes the base must set them too. Varcha keeps the affixes of every base. |
| `digit_separator`, `uppercase_hex`, `small_hex_numbers_in_decimal`, `add_leading_zero_to_hex_numbers` | same names | |
| `leading_zeros` | `leading_zeros` for immediates, `branch_leading_zeros` for branch targets | iced fills its one field from either option by operand kind. |
| `signed_number` | `immediates` for immediates, `signed_memory_displacements` for displacements | `immediates` also offers `Natural`. |
| `displacement_leading_zeros` | `displacement_leading_zeros` | |
| `FormatterOperandOptions::memory_size_options` | `memory_size` | |
| `FormatterOperandOptions::branch_size` | `show_branch_size` | iced writes the branch size before it asks the provider, so a change has no effect there. Varcha applies it. |
| `FormatterOperandOptions::rip_relative_addresses` | `rip_relative_addresses` | iced's formatters read the global option. Varcha applies the operand's. |
| none | `decimal_symbol_addends` | Varcha's own option |

Fast takes a provider as well. Varcha's Fast is a syntax of the same listing body, through which every non-default Fast option already lists, and number options apply to its operands as to the others. A listing with a provider never takes the minimal Fast path that [gate C4](../../benchmarks/c4/README.md) times. iced's `FastFormatter` has no provider because it is a separate formatter with few options, so Fast has no iced reference here.

The provider costs nothing when it is not used. The listing body takes the hook as a type parameter, and the existing entry points pass a unit type whose hook is the constant `false`, which the compiler removes. The two provider functions write through a sink type of their own, so their copy of the body shares no generic function with the existing paths, and they take a trait object rather than a type parameter, so that no private function becomes reachable from other crates. A first build without these two measures changed how the compiler inlined the default paths, and the C4 formatting jobs ran 149,000 to 283,000 fewer instructions. In the final layout the C4 benchmark binary, built with `CARGO_INCREMENTAL=0`, has the same text size as the build without the provider, and 1,837 of its 1,838 functions have the same machine code. The exception, `sign_extended_size`, which only `nasm_show_sign_extended_immediate_size` reaches, assigns two registers in another order and executes as many instructions. `perf stat -e cpu_core/instructions/u` on performance core 7 counted each of the ten formatting jobs (`format-*` and `format-*-inst`, one round of at least 200,000 instructions per stream) three times per build. The medians of the two builds differ by -548 to +1,970 user-mode instructions out of 1.3 to 2.6 billion, within the spread of repeated runs of one build (up to 2,689), and both match the build before the NASM changes of this round to the same noise.

[The provider tests](tests/format_provider.rs) check in all six syntaxes that a provider that changes nothing lists as `format_with`, that a change to every operand lists as the same global option, for each of the 25 changes of every field, and that a change to one slot leaves the other operands alone. [`format_provider`](../../benchmarks/c4/src/bin/format_provider.rs) compares with iced's providers. It takes 131,320 instructions that both engines decode in full: 10,999 rows of iced's formatter fixtures without decoder options in 16, 32 and 64 bits, 65,543 distinct stream instructions and the 64-bit XED inputs. Varcha starts from the settings that `check_format --iced-settings` maps and iced from its fixture factories. Fifteen cases change one option each: every base, the hexadecimal suffix with and without the leading zero, digit separators, the hexadecimal case, small numbers in hexadecimal, leading zeros on and off, unsigned numbers, displacement leading zeros and three memory size settings. Each applies to every operand and to slots 0 to 3 in Intel, MASM, NASM and GAS. Where both engines agree on the default and on the global listing of a case, they agree on all 33,212,725 provider listings, 4,538,593 of which differ from the default listing. In all five syntaxes and for three more cases that iced does not apply per operand (branch size, RIP-relative addresses and `Immediates::Natural`), a provider that changes nothing reproduces `format_with`, a change to every operand reproduces the global option, and on an instruction with one operand that is not a register, a change to its slot gives the global listing and a change to any other slot the default one.

### Option reassembly

[`format_reassemble`](../../benchmarks/c4/src/bin/format_reassemble.rs) lists every distinct non-relative instruction once per option and compares the assembled bytes. Relative branches and RIP-relative operands need a layout and are skipped, except in the [NASM pass](#relative-operands-with-nasm) below. An option passes when it reproduces exactly the instructions that the default listing of the same syntax reproduces and introduces no rejection. On the four streams (50,415 distinct instructions) LLVM MC 21.1, ML64 14.51.36260, GNU as 2.47.20260726 (the MSYS2 mingw-w64 binutils build used for the [assembly checks](#gas-memory-and-address-widths)) and NASM 3.01 gave:

| Option | LLVM MC Intel | LLVM MC AT&T | ML64 | GNU as Intel and AT&T | NASM |
|---|---|---|---|---|---|
| Default listing | 50,399 exact, 16 alternative encodings | same | 47,858 exact, 2,550 alternative encodings, 7 rejected | 50,399 exact, 16 alternative encodings | 50,352 exact, 63 alternative encodings |
| `uppercase_all` | 16 LOCK listings rejected | 16 rejected | pass | pass | pass |
| Upper-case mnemonics, registers and keywords | 16 LOCK listings rejected | 16 rejected | pass | pass | pass |
| `uppercase_hex`, `number_base` decimal and octal, `small_hex_numbers_in_decimal` off, `leading_zeros`, all spacing options, `scale_before_index`, `always_show_scale` on and off, `show_zero_displacements`, `memory_size` `Default`, `signed_memory_displacements` off, `immediates` `Signed`, `first_operand_char_index` with and without tabs, `use_pseudo_ops`, `prefer_st0`, alternative `conditions`, `show_useless_prefixes` | pass | pass | pass | pass | pass |
| `number_base` binary | pass | pass | rejected: ML64 refuses binary literals wider than 32 bits | pass | pass |
| hex suffix `h` | rejected | rejected | default spelling | rejected in both syntaxes (38,742) | pass |
| `immediates` `Unsigned` | pass | pass | 39 sign-extended immediates become wider encodings | pass | pass |
| `always_show_segment_register` | 28,882 gain a 3E prefix | 28,882 gain a 3E prefix | rejected in 64-bit code | pass: GNU as omits the default segment | 28,835 gain a 3E prefix |
| `gas_naked_registers` | | rejected | | pass with `.att_syntax noprefix` | |
| `gas_show_mnemonic_size_suffix`, `gas_space_after_memory_operand_comma` | | pass | | pass | |
| `masm_displ_in_brackets` off | | | pass | | |
| `nasm_show_sign_extended_immediate_size` | | | | | pass |

NASM's 63 alternative encodings are the 16 of the other assemblers and 47 LEAs with a base-free `[index*2 + disp]`. The 16 are padding NOPs written with a zero displacement or repeated 66 prefixes, two indirect JMPs with an ignored REX.W and one zero disp32. NASM rewrites the LEA address as `[index + index*1 + disp]`, which needs no four-byte displacement. [NASM's manual](https://www.nasm.us/doc/nasm03.html) describes this split under effective addresses, together with the `nosplit` keyword that prevents it. For example, `lea rsi, [nosplit rcx*2 + 2]` gives `48 8D 34 4D 02 00 00 00`. Neither iced nor Varcha writes `nosplit`. The NASM `0o` octal and `h` hexadecimal spellings both pass.

With `--xed`, LLVM MC also assembled the 64,341 further distinct 64-bit XED witness inputs. The default Intel listing reproduced 100,981 of all 114,756 inputs exactly, AT&T 101,283 (101,225 before the AT&T vector-length suffixes of narrowing conversions). Every option in the pass rows again matched the default listing, except that `immediates` `Unsigned` widens one Intel `data16 push`. LLVM MC 21 accepts upper-case mnemonics, registers and keywords, but not a mnemonic that follows a prefix (2,960 XED inputs after LOCK, REP, XACQUIRE, `{evex}`, `{nf}` and others), nor any upper-case prefix or decorator such as `{EVEX}`, `{Z}` or `{SAE}` (6,514 more with `uppercase_all`). It also rejects MASM-style number suffixes in Intel syntax.

With `--xed`, GNU as reproduced 101,353 of the 114,756 inputs exactly in Intel syntax and 101,552 in AT&T. It accepts upper-case mnemonics, registers, keywords and prefixes, but rejects upper-case decorators such as `{SAE}` and `{RD-SAE}` (6,700 inputs with `uppercase_all`). Every other pass-row option matched the default listing except: `immediates` `Signed` (2,908 negative imm8 operands such as `palignr mm1, mm5, -0x5b`, rejected in both syntaxes), Intel `signed_memory_displacements` off (64 base-free VSIB displacements above 0x7fffffff), `show_useless_prefixes` (two `es` prefixes before an instruction without memory) and `always_show_segment_register`, which adds a 3E prefix to four EVEX MOVRS inputs. `memory_size` `Default` passes since MOVZX and MOVSX keep their width. GNU as 2.47 rejects the `h` suffix in Intel mode too, so that spelling is for MASM only. Run with `--gnu-as path/to/as --llvm-bin C:/LLVM21/bin`, which reads the labels of the GNU object, COFF or ELF, with `llvm-nm`. Off Windows, `llvm-nm` defaults to the one on `PATH`.

On rustbox (Linux 7.0.0 x86-64, 14 December 2026), LLVM MC 21.1.8 and GNU as 2.46 (Ubuntu binutils, ELF objects) reproduced every LLVM MC and GNU as figure in the table and in the two paragraphs above. The XED set now has 114,754 inputs, two fewer than before. The two EVEX.b VCVTTBF162I[U]BS witnesses have decoded as unavailable since the [`reserved-bf16-sae`](AVX-CENSUS.md#gaps-and-source-disagreements) rule, and the tool takes only available inputs. Neither was exact before. Under LLVM MC's upper-case options, that run also counts 191 inputs where an upper-case mnemonic follows `xacquire`, `xrelease` or `addr32`. For these, LLVM MC keeps only the first prefix byte, the same limit as the 2,960 rejections, which the earlier record counted alone. A re-run after the NASM listing decisions below gave the same LLVM MC and GNU as figures on both input sets.

#### NASM

With `--nasm path/to/nasm`, the tool assembles flat binaries and reads each line's bytes from a table of its labels at the end of the output. NASM reads an unknown name alone on a line as a label and only warns, so the tool passes `-Werror=label-orphan`. NASM 3.01 on rustbox reproduced 99,741 of the 114,754 stream and XED inputs exactly, changed 12,415 and rejected 2,598. Every option matched the default listing except `always_show_segment_register`, where 60,384 inputs gain a 3E prefix, as with LLVM MC. `nasm_show_sign_extended_immediate_size` reproduces 84 more inputs, `show_useless_prefixes` 8 and `memory_size` `Default` one. Before the listing decisions below, the same run gave 98,891 exact, 13,238 changed and 2,625 rejected. The streams stay at 50,352 of 50,415.

The run found three NASM spellings in Varcha and corrected them, matching iced's NASM fixtures. A 64-bit PUSH of a sign-extended imm32 now lists as `push qword` under `nasm_show_sign_extended_immediate_size`, because NASM has no 32-bit PUSH in long mode. A 16-bit IRET outside 16-bit mode lists as `iretw`, because NASM's bare `iret` takes the mode's width, IRETQ in 64-bit code. The 64-bit SYSRET and SYSEXIT list as `o64 sysret` and `o64 sysexit`. See the [option](tests/format_options.rs) and [dialect](tests/dialects.rs) tests.

More spellings follow reassembly where iced's NASM fixtures differ, as decided on 14 and 15 December 2026: a NASM listing carries a pseudo-prefix, an operand-size prefix or an operand order wherever NASM 3.01 would otherwise choose another encoding. NASM listings carry `{evex}` and `{vex}` wherever the Intel and GAS listings do, and NASM 3.01 accepts both prefixes. They also carry `{vex}` on the AVX-VNNI-INT8 and AVX-VNNI-INT16 dot products (VPDPB[SU]{SU}D[S] and VPDPW[SU]{SU}D[S]), whose VEX forms LLVM MC and GNU as keep but NASM replaces with their AVX10.2 EVEX forms. `{vex} vpdpbuud xmm10, xmm6, xmm3` gives the original `C4 62 48 50 D3`, and this rule turned the 192 such inputs exact. NASM reads the rounding operand of VCVTSI2SS, VCVTSI2SD and VCVTSI2SH only after the GPR source, as in `vcvtsi2sd xmm24, xmm17, rax, {rn-sae}`, and rejects it before. It reads that of VCVTUSI2SS and VCVTUSI2SD only before the source and accepts both places on VCVTUSI2SH, so those keep the place that LLVM MC and iced use. Together the two turned 589 inputs exact: 562 that now carry a prefix and the 27 VCVTSI2S* inputs. Without the prefix NASM had picked REX2 for 458 APX-promoted legacy operations, EVEX for 84 VEX forms and VEX for 20 EVEX KMOV, VSM4KEY4 and VSM4RNDS4 forms. 28 of the 458 are register forms in the `02` or `03` direction, which LLVM MC and GNU as do not reproduce either because they choose `00` or `01`. NASM with `{evex}` chooses `02` or `03`, so 28 register forms in the other direction, exact neither before nor after, now count under "Other opcode" below. No NASM spelling selects the other direction: NASM 3.01 knows the brace prefixes `{evex}`, `{nf}`, `{pn}`, `{pt}`, `{rex}`, `{rex2}`, `{vex}`, `{vex2}`, `{vex3}` and `{zu}`, rejects `{load}` and `{store}` as ``not a valid brace token``, and encodes `{evex} add r16b, r17b` and `{evex} add r17b, r16b` both with `02`. The operand order cannot help, because it names the destination. `{rex2}` gives the `00` direction but REX2 bytes.

Two later rules follow the same principle. NASM drops a REX.W that MOV to or from a segment register, SLDT, STR, LAR, LSL and CRC32 with a byte source ignore or only zero-extend with, so their NASM listings carry `o64` when the record has REX.W: `o64 mov rbp, es` gives the original `48 8C C5`, where `mov rbp, es` gives `8C C5`. NASM also encodes the first register of XCHG in ModRM.reg, so an XCHG of two registers lists its ModRM.reg register first, as `xchg ecx, esi` for `87 CE`. The tokens keep the instruction's operand slots. These rules turned 69 inputs exact: 41 of the 363 in "Narrower operand", the 24 XCHG register orders and 4 memory forms of MOV, SLDT and STR with REX.W that LLVM MC and GNU as do not reproduce either.

Against the listings before these decisions, [`format_equal`](../../benchmarks/c4/src/bin/format_equal.rs) finds 2,751 changed lines among the streams and the XED witnesses in three modes, all NASM listings: 1,735 gain `{evex}`, 858 gain `{vex}`, 63 move the rounding operand, 59 gain `o64` and 33 exchange their XCHG registers. In 3 more, XCHG of a register with itself, only the operand slots of the tokens change places. Packed records still list as their general records. The [iced fixture comparison](#text-comparison) counts these spellings as a class of their own where iced's fixtures differ.

Of the non-exact inputs, 12,599 are not reproduced by LLVM MC 21.1.8 or GNU as 2.46 either. These are XED witnesses whose redundant prefixes or fields no listing shows, and names that no assembler knows, such as `reservednop` and AVX10.3 conversions newer than all three. They also include `rep` or `a32` before an operation that takes neither, and SAL's /6 alias. The other 2,414 are specific to NASM. They differ when LLVM MC or GNU as reproduces the same input.

| Inputs | NASM result | Reason |
|---:|---|---|
| 595 | Shorter or other bytes | The base-free `[index*2]` split above. |
| 322 | Narrower operand | NASM drops an EVEX.W that the operation ignores, in 309 inputs of EVEX forms including VMOVW and `{evex} crc32`, and no NASM spelling sets it. In legacy code it drops a 66 that MOV to a segment register and SMSW ignore (9; `o16` would keep it), a REX.W on SMSW (2; NASM 3.01 ignores `o64` there) and the REX.W of a MOV of a sign-extended imm32 to a 64-bit register, which it writes as a zero-extending `B8`+r move (2; `strict dword` would keep it). |
| 345 | Longer | NASM writes a four-byte displacement where EVEX disp8×N applies. This affects most AVX512-FP16 operations with a memory operand, VMOVW, VSM4KEY4, VSM4RNDS4, several AVX10.2 scalar forms and EVEX VMOVDDUP. `vmovsh xmm26, word [rax + 2]` gives `62 65 7E 08 10 90 02 00 00 00`. |
| 203 | Prefix order | NASM writes legacy prefixes in its own order: LOCK before XACQUIRE or XRELEASE, and 66 before REP or REPNE. `xacquire lock add dword [rbx], eax` and `lock xacquire add dword [rbx], eax` both give `F0 F2 01 03`. |
| 128 | Other operand form | FMA4 and XOP register forms place the two registers through the other VEX.W. |
| 152 | Other opcode | NASM uses the other register-register direction of the `{nf}`, `{evex}` and other ALU forms (96), CFCMOVcc (48) and VMOVQ (2). It also uses the `0F 3A 15` VPEXTRW in place of `C5` (2) and the other VPPERM form (4). NASM has no spelling that selects the direction (see above). |
| 1 | Operands exchanged | `fadd st0, st0` as `DC C0`, with the same effect. |
| 15 | Longer | Register moves such as VMOVSS and VMOVUPS keep the load opcode with a three-byte VEX. LLVM MC switches to the store opcode to reach a two-byte VEX. |
| 31 | Invalid | VRCPPH puts the destination into EVEX.vvvv instead of 1111b: `vrcpph xmm1, xmm2` gives `62 F6 75 08 4C CA`, where GNU as gives `62 F6 7D 08 4C CA`. VMGEXIT assembles as `F2 0F 01 C1`, where AMD and GNU as use `F3 0F 01 D9` (see [fixed selectors](FIXED01.md)). |
| 4 | Operands reversed | NASM writes UWRMSR with the value register first, as `uwrmsr r17, 2` for `UWRMSR imm32, r64`. The two register forms assemble with the other ModRM assignment, and the two immediate forms are rejected. XED, GNU as and LLVM MC agree with Varcha's order. |
| 136 | Rejected: unknown name | XOP VPERMIL2PS and VPERMIL2PD (54), AVX10 VBMACOR16X16X16 and VBMACXOR16X16X16 (17), VMOVRSB, W, D and Q (28), VP4DPWSSD and VP4DPWSSDS (12), and PadLock XSHA384, XSHA512, MONTMUL2, XMODEXP and XRNG2 (10). The remaining 15 are RDPRU, INVLPGB, TLBSYNC, MCOMMIT, PSMASH, RMPUPDATE, RMPQUERY, TDCALL, SEAMCALL, SEAMRET, SEAMOPS and FNSETPM, some with `a32` or `fs`. Alone on a line NASM reports, for example, ``label `rdpru' alone on a line without a colon might be in error``. |
| 120 | Rejected: operands | AVX10.2 VCVTPH2BF8, VCVTPH2HF8 and their saturating forms with a YMM or ZMM source or a broadcast. NASM 3.01 accepts the XMM form only, and `vcvtph2bf8 ymm22, zmm3` is rejected. |
| 120 | Rejected: operands | AVX512-FP16 conversions that change the element width, VCVT[U]DQ2PH, VCVT[U]QQ2PH, VCVTPD2PH, VCVTPH2UDQ and VCVT[T]PH2[U]QQ, mostly with a wider memory source or a broadcast. Nine VCVTPH2UDQ inputs pass without their memory size keyword. |
| 92 | Rejected: operands | Other FP16 forms: VRSQRTPH (30), VRSQRTSH, VGETMANTSH and VGETEXPSH in any form, rounding on VMULPH, VCVT2PS2PHX and VCVTUSI2SH, and masking on VCVTSS2SH and VCVTSH2SD. |
| 53 | Rejected: decorator | Rounding or SAE on scalar conversions to a GPR (VCVT[T]SS2[U]SI and VCVT[T]SD2[U]SI). NASM reports `embedded rounding not possible for 128-bit vectors`. |
| 50 | Rejected: Varcha spelling | NASM writes the APX ZU forms as `seta{zu}` or `{zu} seta` and `imul{zu}`, where Varcha lists `setzua` and `imulzu` (40). It names the VMOVW register by its 16-bit name, as in `vmovw xmm10, r11w` (8). It spells the 3DNow! PMULHRW `pmulhrwa` (2), as iced does. Each corrected listing gives the original bytes. |
| 47 | Rejected: other | V4FMADDSS and V4FNMADDSS (12), NOTRACK (11), APX MOVBE register forms and 32-bit EGPR addresses of ENQCMD[S] and MOVDIR64B (9), SM3 memory forms (6), broadcast on VPOPCNTD and VPOPCNTQ (6), and a memory size keyword on CMPSD and VCMPSS with a predicate (3). NASM has no NOTRACK prefix and reads `notrack` as a label, so `notrack jmp rax` gives `FF E0`. |

The rows are NASM 3.01's own encoding choices or table limits, apart from the Varcha spellings that NASM rejects. The APX MOVBE register forms, UWRMSR's immediate forms and the 32-bit EGPR addresses now carry `{evex}`, which NASM rejects as ``instruction not encodable with {evex} prefix``, as it rejected them before. Byte replay keeps every original encoding.

#### Relative operands with NASM

NASM's flat binary output gives a layout. The style `nasm-relative` places each distinct relative instruction in a 16-byte slot at `0x80000000 + 16k`, the address at which it was decoded and listed. It assembles them with `org 0x80000000` and adds the `show_branch_size`, `branch_leading_zeros` and `rip_relative_addresses` options.

| Input set | Relative instructions | Default listing | `show_branch_size` | `rip_relative_addresses` |
|---|---:|---|---|---|
| Streams | 15,128 | 12,993 exact | 14,627 exact, all branches | 501 rejected |
| Streams and XED | 16,273 | 13,256 exact, 41 rejected | 15,054 exact | 789 more rejected |

Without a size, NASM gives a conditional or unconditional branch to a numeric address its near form. `je short 0x80000026` gives `74 24`, while `je 0x80000026` gives `0F 84 20 00 00 00`. With `show_branch_size`, every stream branch reproduces, `short` and `near` included. A RIP-relative operand never reproduces. NASM encodes `[rel N]` with a numeric `N` as an absolute address and warns ``absolute address can not be RIP-relative``. It makes an address RIP-relative only for a relocatable expression such as a label. NASM has no `rip` register, so `lea r8, [rip]` fails with ``symbol `rip' not defined``. Use `render` with a symbol resolver for NASM output that keeps RIP-relative operands. The other 389 non-exact XED branches carry REX or 66 prefixes that their listing does not show, or REP and REPNE in another order. Five `o16 xbegin` inputs are rejected as unsupported in 64-bit mode.

### Comparison with iced's settings

`check_format --iced-settings` maps the settings of iced's own fixture factories onto these fields and compares the same 15,189 examples per style. The exact matches rise from 7,337 to 11,965 for Intel, from 7,510 to 12,092 for NASM, from 7,374 to 12,868 for MASM and from 679 to 11,886 for GAS. Fast stays at 15,004. The remaining differences are not options. They include the reassembly spellings of the [text comparison](#text-comparison) (28 Intel, 89 NASM and 26 GAS examples), decorator placement on rounding forms, MVEX decorator order, iced's `hint-taken` and `,pt` branch hints, Varcha's `{evex}` prefixes on forms that iced lists otherwise, register width aliases, iced's `movabs` for immediates and a few rows of iced's miscellaneous fixtures, which use other settings.

## Packed records

`format_inst(inst, source, syntax, out)` and `format_inst_with` list an `x86::Inst` through its public accessors, without expanding it. `source` holds the record's encoded bytes, as for `Inst::to_instruction`, or is empty for an edited or constructed record. The text equals that of `format_with(&inst.to_instruction(profile, source), ..)` with the default profile in the record's mode. Without source bytes a PC-relative operand lists as in a constructed record, as `[rel 0x1017]`, and a MASM byte directive becomes `{unsupported}`. Options that read encoded field widths, such as `leading_zeros` or `show_branch_size`, decode the source under that profile. The MASM directive check compares the decoded source with the record apart from effects, so an expanded packed record, which carries none, lists the directive like the decoded record.

`Inst::mnemonic` rebuilds the name from the form ID, which takes 23 to 28 ns on the compiler streams. `InstFormatter` keeps the mnemonic, the plain-path decision and Fast's width rule of each listed form in a 1,024-entry table of about 40 KiB. The streams use 74 to about 300 forms, so a stream looks each form up once. All format functions accept any `fmt::Write` writer. With its default options, `Syntax::Fast` lists unprefixed instructions by writing compile-time validated pieces such as `,rax` or `,qword ptr [` straight to the writer. Other options and syntaxes build the line in a buffer. [`format_equal`](../../benchmarks/c4/src/bin/format_equal.rs) checks every packable record of the streams and XED witnesses (494,838) in all six syntaxes through `format_inst`, a reused `InstFormatter` and two option sets against the general record's text. See [C4 formatting](../../benchmarks/c4/README.md#formatting) for timings.

## Text comparison

[check_format](examples/check_format.rs) reads the [iced formatter corpus at eb021de](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Formatter). It checks 15,189 examples in each of five styles across 16, 32 and 64 bits, including the miscellaneous inputs. Every input must decode to its full span. Both formatting APIs must agree, emit no placeholder and return one mnemonic with contiguous nonempty token spans. The presentation column includes only additional matches after folding ASCII case and whitespace and dropping Varcha register sigils. The reassembly column counts the remaining examples whose only difference is a spelling that assemblers decided: a leading `{vex}` or `{evex}`, which keeps the encoding space under LLVM MC, GNU as and NASM 3.01 (28 AVX-VNNI, AVX-IFMA and AVX-NE-CONVERT forms in Intel and NASM listings, and 48 AVX-VNNI-INT8 and AVX-VNNI-INT16 forms in NASM listings), `o64` on the register forms of MOV with a segment register, SLDT, STR, LAR, LSL and CRC32 in NASM listings (10), where iced shows REX.W only through the register, and in NASM listings the rounding operand after the GPR source of VCVTSI2SS, VCVTSI2SD and VCVTSI2SH (3), where iced's NASM fixtures place it before the source and NASM 3.01 rejects that. Differences include alias choice, numeric style, operand widths and decorators. The table measures literal agreement with the selected iced settings. It cannot establish assembler or semantic equivalence.

| Style | iced setting | Exact | Presentation | Reassembly | Other |
|---|---|---:|---:|---:|---:|
| Intel | MemAlways | 7,337 | 3,338 | 28 | 4,486 |
| NASM | MemAlways | 7,510 | 3,505 | 89 | 4,085 |
| MASM | MemAlways | 7,374 | 4,004 | 0 | 3,811 |
| GAS | ForceSuffix | 679 | 9,454 | 0 | 5,056 |
| Fast | Default | 15,004 | 0 | 0 | 185 |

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
cargo test --frozen -p varcha-x86 --features format,encode --test masm --test assembly_widths --test gas_memory --test format_options --test format_provider
cargo run --offline --release --manifest-path benchmarks/c4/Cargo.toml --bin format_provider -- target/inputs ../iced/src/UnitTests/Intel/Formatter [--xed target/xed-inventory/inputs.tsv]
cargo run --offline --release --manifest-path benchmarks/c4/Cargo.toml --bin format_reassemble -- target/inputs target/reassemble --llvm-mc llvm-mc --ml64 path/to/ml64.exe [--gnu-as path/to/as --llvm-bin C:/LLVM21/bin] [--nasm path/to/nasm] [--xed target/xed-inventory/inputs.tsv]
cargo test --frozen -p varcha-x86 --all-features --test evex_inventory -- --ignored
python -m unittest discover -s bindings/python/tests -p test_x86_masm.py
python tools/check_x86_assembly.py ../iced/src/UnitTests/Intel/Formatter/InstructionInfos64.txt
```
