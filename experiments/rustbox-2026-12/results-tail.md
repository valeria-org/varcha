
The majority categories (`majority.*`) cover 13.5 million occurrences, all from workers outside the fuzzer. Their reviewed samples are summarized in [README.md](README.md#mishegos-workers): prefixes before VEX, XOP and EVEX accepted, reserved x87 aliases rejected, prefix runs and FWAIT printed or merged as instructions, AMD's rel16, Knights Corner operations in VEX space (Zydis) and 16-bit addressing in 64-bit code (Ghidra). Every category was checked by its predicate on every record, and the 12 samples per category and worker that triage keeps were read again for this record.

### Fuzzer checks on the divergent records

Each of the 63,323,895 records also went through the fuzzer's other checks. No panic, API inconsistency, encoding failure or stream failure occurred. Varcha accepted 29,401,277 records, and replay and snapshot views held for all of them. 24,127,340 were structural records, and the encoder refused every one. All 5,272,901 other records encoded to an equivalent instruction (1,755,862 byte-identical), and construction from form ID, modifiers and operands gave the same bytes. XED accepted 5,283,237 of them with Varcha's length. Availability and normalized identity matched for all of them. The operands were equal for 4,959,375, and ledger conventions of [DIFFERENCES.psv](../backends/x86/DIFFERENCES.psv) explained the other 323,862. All 2,178,811 Intel and 2,178,811 AT&T listings that LLVM could also decode reassembled with identical bytes, identical re-read text or a reviewed equivalence or LLVM limitation. One record in 16 was also checked as a stream: 3,957,746 sequences at 44,176,579 split points, without a failure.

### Triage before the campaign

Exploratory runs with the same workers came first: a 15-second sliding trial (3,866,624 inputs) and 10 million inputs of each mode, then 10 million havoc inputs to test the record weights. These about 44 million inputs took 0.087 CPU-hours in mishegos and its workers, measured for the 40 million that ran through `campaign.py`. Their review gave the worker categories of [README.md](README.md#mishegos-workers). It also gave the opcode test for MPX and the short UD0 in REX2 map 1, and restricted D5 in `accepts-i64-opcode` to listings that name AAD, because bfd and bddisasm read REX2 there. bfd's lone `rex2` was added to `prefix-token`, and the structural rule no longer needs XED to reject. The trial found one fuzzer gap. LLVM reads `F2 F0 0F 78` with a memory operand as `lock repne vmread`, while Varcha, iced and XED read F2 0F 78 as INSERTQ and need its two immediates. Removing either prefix alone did not give LLVM's reading, so `llvm-ignores-field` now also removes the mandatory prefixes together with LOCK (`several`, commit `8f0272d`).

### Unexplained at the time

The structured run left 2 unexplained records, both LLVM differences of one kind: `66 36 3E 4A 8F 0A 78 10 0A 44 BD` (XOP BEXTR) and `66 64 46 8F 4A 60 12 49 C7 BA AF` (XOP LWPVAL). The 66 and REX prefixes before the XOP escape cause #UD, and Varcha rejects. iced and XED need the four-byte immediate of the XOP form, which the input does not contain, and yaxpeax rejects. LLVM applies 66 to the immediate and reads 11 bytes. `llvm-only-accepts` required iced to reject. Commit `eeb2a0a` lets iced need more input as well, and the final triage leaves no unexplained difference. The reproducer replays as passing and was not added to `regressions/`.

### Result

The campaign found no product defect, so there is no product fix, form ID or ledger change. All 72,781,724 disagreements between a worker and Varcha fall into a reviewed category, with 0 unexplained. All 74 reproducers in `regressions/` replay as passing with the final harness on Linux.

