# x86 listings and assembler checks

The default listing uses Intel operand order. `Syntax::Fast` uses compact separators, hexadecimal suffixes and a shortened memory expression. GAS reverses most operand lists, adds register and immediate sigils, and identifies memory widths with mnemonic suffixes where needed. NASM places the segment inside the memory expression and uses [NASM size keywords](https://www.nasm.us/doc/nasm03.html). MASM follows [Microsoft's BCST and rounding syntax](https://learn.microsoft.com/en-us/cpp/assembler/masm/instruction-format). Immediate-bearing forms such as VGETMANTPS attach MASM rounding after the immediate. Use `render` for UTF-8 token spans, radix controls and symbol resolution. Each operand number refers to the underlying instruction even when a style reorders operands.

`format` and `render` produce listings. To keep redundant prefixes, ignored fields, branch widths and noncanonical selections, replay unchanged bytes. Use typed construction and encoding for edits. An unencodable structural record can still have a listing. For example, an EVEX zeroing bit with no selected mask remains visible on a recognized vector form. Availability and the invalid-encoding modifier report the conflict.

## Text comparison

[check_format](examples/check_format.rs) reads the [iced formatter corpus at eb021de](https://github.com/valeria-org/iced/tree/eb021de2c9296bd3916fbc0645de1882d766aa33/src/UnitTests/Intel/Formatter). It checks 15,189 examples in each of five styles across 16, 32 and 64 bits, including the miscellaneous inputs. Every input must decode to its full span. Both formatting APIs must agree, emit no placeholder and return one mnemonic with contiguous nonempty token spans. The presentation column includes only additional matches after folding ASCII case and whitespace and dropping Varcha register sigils. Differences include alias choice, numeric style, operand widths and decorators. The table measures literal agreement with the selected iced settings. It cannot establish assembler or semantic equivalence.

| Style | iced setting | Exact | Presentation | Other |
|---|---|---:|---:|---:|
| Intel | MemAlways | 7,337 | 3,338 | 4,514 |
| NASM | MemAlways | 7,587 | 3,505 | 4,097 |
| MASM | MemAlways | 7,374 | 4,004 | 3,811 |
| GAS | ForceSuffix | 679 | 9,454 | 5,056 |
| Fast | Default | 15,004 | 0 | 185 |

Fast retains explicit address-size prefixes in 89 examples, distinguishes six immediate PUSH stack widths and disambiguates 40 broadcast widths. Other differences are 26 SAE placements, 16 vendor names, six Knights Corner compare predicates and two legacy names. A Knights Corner predicate without a defined comparison name keeps its numeric immediate. See [the focused cases](tests/fast_dialect.rs) and [Intel's coprocessor reference](https://www.intel.com/content/dam/develop/external/us/en/documents/327364001en.pdf).

## GAS memory and address widths

The [memory tests](tests/gas_memory.rs) distinguish the size of the operation from the address size. For example, `48 0F BA 20 5A` is `btq $0x5a, (%rax)`. Dropping the `q` makes LLVM MC choose the 32-bit operation. The same issue affects BTS, BTR and BTC with an immediate and a memory operand. A register index already spells the data width. In 16- and 32-bit modes, SGDT, SIDT, LGDT and LIDT use explicit `w` or `l` suffixes even though both forms transfer six bytes.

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
cargo test --frozen -p varcha-x86 --features format,encode --test masm --test assembly_widths --test gas_memory
cargo test --frozen -p varcha-x86 --all-features --test evex_inventory -- --ignored
python -m unittest discover -s bindings/python/tests -p test_x86_masm.py
python tools/check_x86_assembly.py ../iced/src/UnitTests/Intel/Formatter/InstructionInfos64.txt
```
