### mishegos workers

`varcha-fuzz mishegos` ([mishegos/README.md](mishegos/README.md)) classifies every [mishegos](https://github.com/trailofbits/mishegos) worker that disagrees with Varcha's default worker on an x86-64 input. Verdicts are compared as in check 5. A verdict is a length (`S_SUCCESS`) or a rejection (`S_FAILURE` or `S_PARTIAL`), and two rejections agree. Before classifying, the triage runs the fuzzer's single-input checks on the same input at IP 0. In the predicates, "the fuzzer's XED" (iced, LLVM) is that run's verdict, and "classified" means the fuzzer gave that oracle's difference a category from the tables above. The rules are tried in the order listed. Every rule was written after reviewing sampled instances from the exploration runs (fuzz/RESULTS.md), and the samples of the recorded campaign were reviewed again. A disagreement that no rule matches is unexplained. The default worker must also give the fuzzer's own Varcha verdict.

Workers that the fuzzer also runs (mishegos's iced, LLVM, XED and yaxpeax builds):

| Category | Predicate | Justification |
|---|---|---|
| `fuzzer.CATEGORY` | The worker's verdict equals the fuzzer's verdict of the same oracle, and the fuzzer classified the difference as CATEGORY. | The worker uses the same decoder: iced 1.22.0 and yaxpeax-x86 2.2.1 with default options, the same LLVM 21.1.8 library and XED v2026.11.29. The fuzzer's review applies unchanged. |
| `xed-chip-all-mpx` | XED's verdict differs from the fuzzer's XED, and the opcode after the prefixes is 0F 1A or 0F 1B, in legacy encoding or with REX2. | The mishegos XED worker selects chip ALL, which includes MPX. The fuzzer removes MPX, and XED then reads these opcodes as hint NOPs as Varcha's presets do (check 6). With MPX, XED decodes BND instructions and rejects their invalid forms. |
| `xed-chip-all-ud0-short` | XED's verdict differs from the fuzzer's XED, and XED accepts 0F FF (or FF in REX2 map 1) without a ModRM byte. | Chip ALL includes PPRO_UD0_SHORT, which the fuzzer removes. Varcha and the fuzzer's XED read UD0 with a ModRM byte. |

`varcha-strict` (the `strict-encoding` option, opt-in):

| Category | Predicate | Justification |
|---|---|---|
| `strict.structural` | It rejects a structural record of the default worker. | STRICT_ENCODING rejects what the default decoding keeps for structural inspection (CONTRACT.md, Operands and effects). |
| `strict.reserved-hint`, `strict.invalid-hint-operand` | It rejects an available default record whose `hint_status` is `Reserved` or `InvalidOperand`. | STRICT_ENCODING rejects reserved hints and invalid register forms of the hint space ([backends/x86/README.md](../backends/x86/README.md)). |

The other workers (bfd, Capstone, DynamoRIO, fadec, Zydis, bddisasm and Ghidra):

| Category | Predicate | Justification |
|---|---|---|
| `bfd-data-directive` | bfd's text is a `.byte` directive. The verdict is read as a rejection, and the category applies if Varcha rejects. | libopcodes prints bytes it cannot decode, including a truncated instruction, as data and returns a length. mishegos records that as success. |
| `prefix-token` | The worker's length covers only legacy and REX prefixes, possibly followed by a lone D5. The verdict is read as a rejection, and the category applies if Varcha rejects. | As `llvm-prefix-token`. bfd prints a prefix (`lock`, `cs`, `rex.W`, `rex2`) as an instruction of its own before an undecodable or truncated one. |
| `mpx-space` | The opcode after the prefixes is 0F 1A or 0F 1B, in legacy encoding or with REX2, and Varcha agrees with the fuzzer's XED. | Varcha's default reads the former MPX space as reserved NOPs, as XED without MPX and iced without its MPX option do ([backends/x86/README.md](../backends/x86/README.md), [MPX.md](../backends/x86/MPX.md)). Workers that decode MPX read BND instructions or reject their invalid forms. |
| `reads-past-input` | The worker accepts with a length greater than the input. | This is not a verdict on the input. DynamoRIO's `decode` takes no length and reads the bytes left in mishegos's input slot. Ghidra's load image returns zeros after the buffer. |
| `majority.xed-iced.DIR` | Varcha's verdict equals the fuzzer's XED and iced verdicts. DIR is `worker-rejects`, `worker-accepts`, `worker-length` or `worker-crashes`. | Three decoders against one. Sampled causes are listed below the table. |
| `majority.xed-llvm.DIR` | Varcha's verdict equals the fuzzer's XED and LLVM verdicts, and the fuzzer classified iced's difference. | Three decoders against one where iced cannot vote. Samples are APX encodings and extensions newer than iced 1.22, such as MOVRS, USER_MSR and the AVX10.2 BF16 operations. |
| `majority.iced-llvm.DIR` | Varcha's verdict equals the fuzzer's iced and LLVM verdicts, and the fuzzer classified XED's difference. | Three decoders against one where XED's difference is reviewed, for example PadLock selectors (`xed-padlock-exact-selector`) and REX2 D6 (`xed-rex2-udb`). |
| `accepts-i64-opcode` | The worker accepts, the first byte after legacy prefixes and REX is one of the opcodes of `structural.i64-opcode` (D5 only when the worker's text names AAD), and neither the fuzzer's XED nor iced gives the worker's verdict. | SDM Vol. 2D, Table A-2 marks these opcodes invalid in 64-bit mode. Ghidra decodes far JMP (EA) and AAD (D5, the REX2 escape in APX) in 64-bit code. |
| `sixteen-bit-address-in-64-bit-mode` | The worker accepts, and its listing names BX, BP, SI or DI inside a memory operand. | 64-bit mode has only 64- and 32-bit addressing (SDM Vol. 1, 3.3.7). Ghidra takes a second 67 prefix as a return to 16-bit addressing. |
| `amd-rel16-branch` | Near Jcc, JMP or CALL with 66 among the prefixes. The worker's length is two bytes shorter than Varcha's, and the fuzzer's iced or iced-NIC gives Varcha's length. | As `llvm-amd-rel16-branch`. bfd reads AMD's rel16. |
| `structural.SUB` | Varcha's record is structural, varcha-strict rejects and the worker rejects. SUB is the fuzzer's structural category for iced, XED or LLVM on the same input, or else follows the record's markers (`invalid-lock`, `reserved-encoding`, `unavailable`). | As the fuzzer's structural categories (CONTRACT.md). varcha-strict gives the worker's verdict. |
| `majority-strict.xed-iced.worker-accepts` | Varcha's record is structural. varcha-strict, the fuzzer's XED and iced reject, and the worker accepts with another length. | Three decoders, among them Varcha's strict decoding, reject an encoding that the worker decodes. Samples are bfd reading LOCK Jcc with 66 as AMD rel16 and Ghidra dropping the immediate of VGETMANTSS and VRNDSCALESS with a reserved field. |
| `same-as-ORACLE.CATEGORY` | The worker's verdict equals the fuzzer's verdict of ORACLE (tried as XED, iced, LLVM, yaxpeax), and the fuzzer classified that difference as CATEGORY. | The worker reaches the same verdict as a reviewed difference, and the category's evidence concerns Varcha's record and the input, not the oracle. For example, a worker without AVX10.3 rejects as iced does (`newer-than-oracles.avx10.3`), and Zydis accepts REX2 FEMMS as XED does (`xed-accepts-rex2-vendor-opcode`). |

Sampled causes of the majority categories, from the reviewed samples:

* bfd accepts VEX, EVEX and XOP after REX or a 66, F2 or F3 prefix, EVEX with reserved fields (printed `{bad}`) and REX2 before map-0 row 4 (INC and DEC), which APX reserves. It rejects the reserved x87 aliases (FSTP1, FXCH4, FCOMP3 and FCOMP5) and prints a REX prefix that a later legacy prefix cancels as an instruction of its own. Its lengths differ where it merges FWAIT with the following x87 instruction and where it reads AMD's rel16 for 66 with a near branch.
* Capstone accepts VEX after REX, VEX and MMX operations after a conflicting 66, F2 or F3, and GETSEC with REX. It rejects the reserved x87 aliases and APX encodings, and gives UD0 and UD1 without their ModRM bytes.
* DynamoRIO accepts VEX after legacy prefixes, mask operations with reserved VEX.L or W bits and MMX operations with F2 or F3. It rejects the RAO-INT operations (AADD, AAND, AOR, AXOR), FNENI and FNSETPM, MOV DR with prefixes and PREFETCHWT1, and reads XBEGIN with 66 as rel32.
* fadec rejects the reserved x87 aliases (FSTP1, FXCH4, FFREEP, FSTPNCE), AVX512ER, SM3 and the XOP rotates and FMA4 forms that the samples show.
* Zydis rejects CMPccXADD in these samples and accepts Knights Corner operations (JKZD, KCONCATL, VPREFETCHE2) in VEX space. Varcha decodes those only with its `x86-knc` preset.
* bddisasm accepts XOP with a reserved W or L bit, FRINEAR (DF FC) and CLEVICT0 in VEX space, and rejects XSTORE with ModRM C0.
* Ghidra accepts FE /2 to /7, legacy SSE and MMX operations with conflicting mandatory prefixes and VEX after legacy prefixes. It rejects a REX prefix followed by a segment prefix, which the SDM ignores rather than faults (Vol. 2A, 2.2.1), and some reserved NOP and prefetch forms. Its lengths differ where it reads 16-bit addressing after two 67 prefixes and AMD's rel16 for 66 with a near branch.
