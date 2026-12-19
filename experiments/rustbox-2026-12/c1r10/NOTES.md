# Tenth round notes (c1r10)

Worktree /home/claude/projects/varcha-ws/varcha-c1, branch owner/c1-round10 from 28e66ec.
Cores 3,4 mine (timing). Build on E-cores 8-19. CARGO_INCREMENTAL=0.

## Log
- base 28e66ec counts (shapes, core 4): inst-next mixed 131.4 instr / 26.8 cyc / 0.007 bm; cpp 133.8 / 38.4 / 0.431; evex 207.0 / 32.6 / 0.016. iced: mixed 124.2 / 24.5; cpp 128.0 / 36.8 / 0.472; evex 197.6 / 32.0.
- e1: recognize_full with REX select (w0/w1 words), escape plain if: LLVM if-converted escape to cmovs, no_base sete, and packed Plain fields into one u64 then unpacked: mixed 164 instr / 34.8 cyc. BAD.
- e2: Result<Option> return + cold_path on escape + no_base from w[] read: branches kept but packing remains: 153.8 / 32.4.
- e3: Plain fields widened to usize/u64 (no packing): mixed 130.3 / 24.3-25.1, cpp 132.7 / 37.1 / 0.479 bm (modrm became a branch), evex 211.1 / 32.3.
- e4: + select_unpredictable for modrm len: mixed 129.9 / 25.0, cpp 132.2 / 35.3 / 0.398, evex 210.1 / 32.5.
- e5: len passed as usize to the cursor (plain_record), adds reordered: mixed 132.0/24.8, cpp 134.6/36.2/0.445, evex 210.2/32.2
- e6: CODED table (form ID + header by entry and REX.W): 136.9 instr — index math + spills; rejected (diff in e6.diff)
- gate pairs (10, core 3, load ~1.2, 2.2 GHz): base->e5 inst-next/iced: mixed 0.924, backend 1.026, cpp 0.966, holdout 1.042, avx 1.026, evex 1.012. base->e4: mixed 0.931, backend 0.947, cpp 0.939, holdout 0.952, avx 1.022, evex 1.023. C1 e4: mixed 1.087, cpp 0.957, evex 1.031
- bench binary counts (cntb.sh): base inst-next mixed 131.1/27.1; iced mixed 124.0/22.5-23.6; e4 mixed 129.6/25.2. evex: base 203.5/32.0, e4 210.9/33.1, iced 197.7/31.7
- e7: e4 with one word (w0>>8): rex select became a real branch (hint.rs:879 = 28% of cpp misses). cpp 0.447 bm.
- e8: rex from REX_BYTES table + W by compare, w0>>8: 144.7 instr (spills). bad.
- e9 (STEP 45 candidate): w0/w1 words, x = select(is_rex, w1, w0), rex = REX_BYTES[b0], escape cold branch, no_base from w[] read, modrm select, Plain fields widened.
  shapes: mixed 129.6/25.1, cpp 131.8/35.4/0.397, evex 208.7/32.2.
  10 gate pairs base->e9 (load 2.5-3): mixed 0.931, backend 0.943, cpp 0.951, holdout 0.933, sse 0.960, avx 1.011, evex 1.020, 16/32 0.970-1.019. C1 e9: mixed 1.086, cpp 0.965, evex 1.031.
  bench counts: evex 203.2->210.0 instr (+7), avx 185.3->192.5: w1 bytes forwarded into vector heads by GVN and spilled.
  tests: cargo test -p varcha-x86 debug: 431 passed 0 failed. check ok 13713930/5804182/0. lengths 17338476/370920/1325386/0.
- STEP 45 committed 1ade89c (= e9 code + unit test full_heads_match_recognize).
- e10: u16 words: worse (mixed 133.8/26.2). e11: wide by compare on s45: 140 instr (RA blowup).
- e12: wide by compare + select of widths[1]/[0] (folded back to indexed load by LLVM): mixed 131.6/24.7, cpp 133.8/35.1/0.398. c3 shape 22.2 cyc.
- e13: + len as usize via plain_record: 135.1/25.1. e14: + ADDRESS1 (opcode byte folded): 131.7/25.0. No gain.
- probe3: constant length (black_box 3) for 4889c3 repeated: 139 instr, 24.1 cyc => repeated-shape loop is throughput-bound (~5.8 IPC), not chain-bound.
- inst-widths on s45 (3 runs): mixed 4.37-4.43 vs inst-next 4.92 vs iced 4.49-4.78: no-chain bound ~0.95 of iced on mixed; cpp/evex inst-widths >= inst-next.
- shapes s45 cycles: c3 23.3, 4889c3 22.6, 488b442420 24.4, 4883ec08 28.9, e8 24.3, 85c0 22.7; iced c3 15.2, 4889c3 25.5, 85c0 20.3, e8 18.8.
- e16: u32 words on s45: mixed 129.3/24.9, VEX c5 shape still 213 (forwarding persists).
- e17: test 62/C4/C5 in decode_inst_len before plain head: evex 199.3/31.3, avx 182.6/28.5, mixed 135.7/25.6 (+6).
- e18/e19: LEADS table with VECTOR mark, test before plain head: evex 196.8, mixed 135.4 (+6, RA).
- e20: exit inside recognize_full on LEADS VECTOR before the word loads (u32 words): mixed 131.3/24.7, cpp 132.7/35.5, evex 197.1/30.6, avx 181.3/27.9. Pairs s45->e20: evex 0.924, avx 0.932, mixed 0.994, cpp 1.007, backend 1.017.
- e21 = e20 with u64 words. pairs e20->e21: mixed 0.977 cpp 0.982 evex 0.990. 
- STEP 46 = e21, committed. 10 pairs s45->e21 (load 4.5): mixed 0.982 (C1 1.076->1.049), backend 1.011, cpp 0.993 (0.973->0.959), holdout 1.001, sse 0.997, avx 0.912 (0.972->0.888), evex 0.901 (1.028->0.935), 16/32 0.994-1.021.
  tests 432 passed; check ok; lengths ok.
- NEXT: group heads' length from the group's first entry (shared member tail), F6/F7 uneven.
- IMPORTANT: shapes binary codegen differs from bench binary; decide with cntb.sh (bench binary perf counts) and raw pair ratios.
- iced on mixed is bimodal in timing: 4.44-4.54 or 4.76-4.80 ns at the same clock; pairsum now prints raw B/A inst-next.
- e22: group heads take length from first entry (group() const fn, UNEVEN for F6/F7): bench mixed 131.9/24.4, evex 196.2/30.1. pairs vs s46: mixed 0.970/0.978 norm, raw 0.986; cpp 1.015 norm, raw 0.992.
- e23 (separate value paths): shapes better, bench worse (139.7/25.4). e24, e25 worse in bench.
- e26 = e22 + REX.W by compare of b0: bench mixed 134.8/23.9, evex 197.8/29.7, cpp 137.1/35.8 (s46 cpp 35.9). Pairs vs s46: raw mixed 0.962, cpp 0.980, evex 0.988, avx 0.975, backend 0.997, holdout 1.001; norm mixed 0.992, cpp 0.994.
- STEP 47 = e26 committed. tests 432 ok, check ok, lengths ok.
- e27 (layout as merged value on s47): bench mixed 23.7 (s47 23.8), evex 29.5 (29.8), cpp 34.7 (35.5). marginal.
- e28 (Width::tail widened before mask): no codegen change (LLVM keeps and r8b + movzbl).
- e29 (len as usize to cursor): +7 instr, worse.
- chain analysis (s47 bench trace): ~22 cycles: lea, b0/w0/w1 loads, rex test, cmov, movzbl raw, CACHE layout+tail loads, and/movzbl tail, 3-op lea, cmovb, add, movzbl len, add at.
- e30 (HEADERS table on s47): bench mixed 144.4/24.9 — worse. Rejected again.
- e31 (SHORT_LENGTHS 64K table by opcode+next byte, WIDE_LENGTHS for B8-BF imm64; escape inline): bench mixed 153.7/24.0 (RA blowup).
- e32 (same with escape as separate function): mixed 140.0/24.4, evex 30.8, cpp 36.2 — worse than s47 (134.9/23.8).
- inst-widths vs inst-next (s47): mixed 4.46-4.48 vs 4.59-4.61: chain now ~2.5% on mixed; e32 inst-widths 4.20 (codegen context).
- probe: constant advance (black_box(1)) for repeated c3: 16.1 cyc vs 23.3 → chain ~23 cyc in s47; per-op chain analysis: lea, w loads (5), and/cmp/cmov, movzbl, CACHE loads (5), and/movzbl tail, 3-op lea, cmovb, add, movzbl, add.
- e33 = SHORT_LENGTHS[x16] (64KB const table by opcode + next byte) + cold branch for no_base/MOV imm64 W + escape separate fn + len as usize: bench mixed 145.3/22.8, evex 29.9, cpp 34.0. shapes c3 20.0.
  pairs s47->e33 raw: mixed 0.958, backend 0.973, cpp 0.976, holdout 0.973, sse 1.006, avx 1.008, evex 1.005; C1 mixed 1.019 -> 0.993.
- STEP 48 = e33 committed (+W assert). tests 432, check ok, lengths ok. text +138 KB (table copies).
- e34 (W fix as data): 143.5/24.3 worse (went onto chain).
- e35 = guard `mr&0xc7==4 || raw&0xf8==0xb8` then cold inner test: bench mixed 140.5/21.8, evex 29.3, cpp 34.5.
  pairs s48->e35 raw: mixed 0.959, backend 1.019, cpp 0.996, holdout 1.009, sse 0.988, avx 0.986, evex 0.982. C1 mixed 0.986->0.939 (0.857-0.955). compiler16 straddles 0.904-1.010 (unchanged code).
- STEP 49 = e35 committed. tests 432, check ok, lengths ok.
- 10 pairs base->s49 (load 3): raw mixed 0.807, backend 0.929, cpp 0.890, holdout 0.924, sse 0.943, avx 0.897, evex 0.911, 16/32 0.995-1.001.
  C1 med B: mixed 0.945 (0.917-0.959), cpp 0.920, evex 0.930, compiler16 0.983 (0.968-1.000!), compiler32 0.940, branch32 0.899.
- e36 = two-prefix fast path in legacy recognize_merged (compiler16 has 57/197 records with 67 66): bench compiler16 160.7/26.5 -> 152.5/24.7.
  pairs s49->e36 (8, +stream job) inst-next raw: compiler16 0.934, arithmetic16 0.930, arithmetic32 0.922, branch32 0.945, branch16 0.984, address16 0.975, compiler32 1.015, long-mode 0.987-1.004.
  stream raw: compiler16 0.932, branch16 0.948, arithmetic16 0.972, compiler32 1.044, branch32 1.028, mixed 1.046, sse 1.035.
- STEP 50 = e36 committed. tests 432, check ok, lengths ok.
- 6 pairs base->s50 with stream: inst-next raw compiler32 1.016 (regression from step 50), stream raw branch32 1.016, compiler32 1.027, arithmetic32 0.991; mixed stream 0.841.
- e37 (two-prefix in selectors): lost compiler16 gain. rejected.
- e38 = step 50 limited to 16-bit (p.mode == 16): pairs s50->e38: inst-next raw arithmetic32 1.089, branch32 1.076, compiler32 0.986; stream raw compiler32 0.908, branch32 0.964, arithmetic32 0.970, arithmetic16 0.962. C1 e38: arithmetic32 0.892, branch32 0.903, compiler32 0.940.
- STEP 51 = e38 committed. tests 432, check ok, lengths ok.
- d1 (modrm from member layout in cold test, dev tree): mixed 139.1/22.1 vs d0 141.4/21.4; rejected. Stopped development at step 51.
- FINAL: steps 45-51 committed; README commit bf0b738. fullcheck on 5d93f9a: all rc=0 (saved fullcheck-5d93f9a-summary.txt). Re-running fullcheck on bf0b738 (label c1r10).
- standing st (load 6.5-7.8), st2 (load 30-33), gate 10 pairs: C1 inst-next passes all 15 (max 0.959-0.968 per run).
- scratch cleanup: removed tree-dev, tree-6f9ed68, experiment binaries.
- cleanup: removed worktree target/ws and target/debug (7.3 GB) after the final fullcheck; disk 27 GB free before.
## Follow-up after merge (coordinator, 16:22)
- merged main 75f4f76 -> 5f71d7f. SHORT_LENGTHS: 2 full copies in bench binary (0x2abd4, 0x90e68). static -> step 52 f0b2211, .rodata -65,536. pairs raw 0.990-1.007.
- MISTAKE found: builds under /tmp (scratch exports) used rustc 1.98.0 (rustup dir override only for /home/claude/projects/varcha-ws). Affected: bench-250c3f9 (first standing/gate, redone), bench-6f9ed68 (stream claim, redone: recovered on 3 of 4, branch32 1.012 raw), d0/d1 rejected row (redone), footprint exports (redone with RUSTUP_TOOLCHAIN=1.100.1).
- final standing fst / gate fgate (250c3f9 vs f0b2211), C6 6 rotations (c6/), footprint fp/. Docs 2d252eb, raw fix 2312f73. fullcheck c1final started 16:57.
