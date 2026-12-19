# x87 decode-speed round (owner/x87, worktree varcha-c4, from main c019428)

Cores: timing on P-cores 6 and 7 (C1 owner uses 3, 4); builds on 8-19; CARGO_INCREMENTAL=0.
Runner: scratchpad/bench/run.sh, MAXLOAD=80, OUT under scratchpad/x87/.

## Streams
- gen.py calls benchmarks/x86-legacy/run.py workloads(tests, paired=True) as zydis/run.py does,
  into x87/gen; floating16/32 (and compiler16/32) match the sha256 pins of benchmarks/zydis/streams.csv;
  the other legacy streams are byte-identical to varcha/target/inputs-legacy.
- Copied floating16.bin / floating32.bin to varcha-c4/target/inputs-x87 (fourth input folder).
- main.rs: NAMES gains floating16 (after compiler16) and floating32 (after compiler32); 17 streams.
- yaxpeax agrees on all boundaries of both x87 streams.

## First look (main, core 7, 3 rounds, unloaded)
- floating16: iced 4.82, yaxpeax 6.20, inst-next 36.27, lengths 10.31, summary 8.59
- floating32: iced 3.75, yaxpeax 5.34, inst-next 30.24, lengths 7.34, summary 6.94
- floating32 mix: 272 records, ~80 x87 (all unprefixed), 67 NOP 90.

## Cause
- 16/32-bit record: legacy_inst head misses (CACHE[D8..DF] key 0) -> other_inst (inline never)
  -> plain66 / prefixed_with -> index::legacy::floating (selectors, x87::size, x87::form,
  validate, address_end) -> view.inst() -> Plan::Replay -> packed_inst -> unanalyzed -> replay
  -> decode_inner (general reader, 304-byte Instruction) -> Inst::from_instruction.
- summary_at legacy: recognize_with miss -> other_brief -> extended_summary -> prefixed ->
  deferred -> floating (x87::form + validate) -> summary. No general decode, but a long chain.
- scan_lengths legacy: LegacyHeads::len miss (0) -> exact_len -> summary_at -> same as summary.
- Long mode: x87 also goes to general_inst (not in scope, C1 owner's head).

## Baseline (main c019428 + 17-stream bench), out-base, 3 runs x 5 rounds, core 6, load 1-4
- floating16: iced 4.98 yax 6.16 inst-next 36.51 stream 37.04 summary 8.60 lengths 10.14 inst 37.41 -> C1 7.33, C3 2.04
- floating32: iced 3.80 yax 5.34 inst-next 30.62 stream 31.61 summary 6.99 lengths 7.34 inst 31.70 -> C1 8.06, C3 1.93

## Step 1 (727a2cf): x87 heads in the legacy plain reader
- legacy.rs: PREFIX[D8..DF] = SPECIAL; head<FULL, X87>; arm 0xd8..=0xdf if X87 && FULL -> x87_head;
  X87_HEADS [u32; 2048] by (op&7)<<8|mr built in const from x87::form/size (now const fn);
  layouts Empty/Rm/RmReg/RegRm; tag 10 rows in REG_FIELDS (ST0) / LOW_FIELDS (ST(i)).
  recognize (bind/expand users) keeps X87=false; recognize_with / recognize_merged X87=true.
- test x87_heads_match_the_general_reader: record, summary, lengths vs decode_inner for every
  D8-DF x mr x 3 SIB bytes x 12 prefix sets x 5 profiles x 2 modes; ~89k fast-path hits.
- checks: x86 tests 432 passed; packed ok 13713930/5804182/0; lengths 17338476/370920/1325386/0.
- pairs out-s1 (6, 11 rounds, main vs s1): floating16 inst-next rel 0.122, C1 7.42 -> 0.911 (0.896-0.937),
  lengths rel 0.284 C3 0.592; floating32 inst-next 0.116, C1 8.14 -> 0.944 (0.901-0.965), lengths rel 0.411,
  C3 0.804 (0.760-0.811) MISS. Others 0.95-1.03; long-mode loops byte-identical (moved addresses).
- floating32/compiler32 lengths: avg len < 2.5 bytes -> scan_chains 'dense' -> serial run_summaries.

## Step 2 (a7967af): legacy length scan keeps chains on short instructions
- Heads::short_dense() default true; LegacyHeads false. (run_legacy serial head loop tried: 14.4 cyc;
  chains: 12.9; both: 13.3 -> dropped run_legacy.)
- counts floating32 lengths 79.8 -> 81.4 instr, 15.8 -> 12.9 cyc; compiler32 76.2 -> 73.9, 15.0 -> 12.0.
- pairs out-s2 (6, s1 vs s2): lengths floating32 0.895 (0.801-0.936), compiler32 0.874; C3 floating32 0.675,
  compiler32 0.630; others' lengths 0.96-1.03. inst-next/summary on 32-bit moved with iced's placement only.

## Step 3 (1010fd3): WAIT head
- 9B shape: 58 ns -> 2.47 ns record, 54 -> 1.95 summary (16 and 32).
- pairs out-s3 (6): noise, floating16 summary 1.034 (1.009-1.056) inst-next 1.024; checking with out-s3b (10 pairs).

## Counts main -> s3 (count-main.csv, count-s3.csv)
- floating16 inst-next 990.9 -> 154.8 instr, 192.4 -> 24.9 cyc; summary 275.4 -> 91.1; lengths 320.8 -> 98.7 (53.3 -> 14.7 cyc)
- floating32 inst-next 837.5 -> 126.6, 161.2 -> 18.4 cyc; summary 227.5 -> 69.8; lengths 235.8 -> 82.4 (38.1 -> 12.7 cyc)
- long mode x87 still general: shapes 64 d945f0 80.5 ns record, 70.0 summary.

## Step 3 rejected, reverted (fae33d5)
- out-s3b (10 pairs, legacy streams, s2 vs s3): facade stream 1.007-1.075 (compiler32 1.075), inst-next 0.99-1.03.
- miss-exit variant (bin-t7, out-s3c): stream up to 1.075, lengths 1.04-1.08 on 32-bit. Rejected too.

## C6 (out-c6, 6 rotations, load ~3): fresh Zydis build target/zydis-x87 (run.py, mishegos zydis tree b4ebc9a, zycore 75a36c4, unmodified)
- floating16 end: Rust inst 6.17, C 5.95, C+f 16.06 vs vis 37.31 full 48.27 -> 0.41-0.50 / 0.32-0.38; C/Rust 0.89-1.04
- floating32 end: 5.20, 4.91, 14.20 vs 32.44 / 42.20 -> 0.42-0.45 / 0.32-0.34; C/Rust 0.91-0.98
- main: floating16 C+f 53.90 (1.42-1.46 / 1.09-1.13), C/Rust 1.11-1.19; floating32 46.34 (1.40-1.67 / 1.07-1.28), 1.11-1.35

## Standing (out-stand, 3 pairs main vs s2, 5 rounds, all jobs, load 3.1-3.7)
- floating16 inst-next 36.25 -> 4.53 (iced 4.86): C1 0.92-0.94, stream C1 0.92-0.95, C3 lengths 0.58-0.59
- floating32 inst-next 30.55 -> 3.54 (iced 3.73): C1 0.94-0.96, stream C1 1.06-1.08 (miss, like compiler32), C3 0.66-0.68
- others: within placement noise; compiler32 lengths 2.75 -> 2.36; 16-bit summaries +1-4%.

## Docs: benchmarks/inst/X87.md + benchmarks/inst/x87/ raw (commit 94bd8cc). fullcheck x87 running.
- Final: 273af37 (code = fae33d5 = a7967af tree). fullcheck x87 all rc=0. Deleted scratch main-src and worktree target/dev.

# Round 2 (owner/x87-long from owner/x87 + merge main 75f4f76 = a3d98c3)
- 8218171 floating64 (vector.c, x86_64 -mno-sse; 779 B, 260 instr, 119 x87); x86-legacy/run.py writes it; zydis streams.csv pin + run.py 64-bit from legacy folder; inst NAMES.
- target/ of the worktree had been deleted (coordinator cleanup); regenerated target/inputs-x87.
- Baseline out-lbase (l-main): floating64 iced 4.55 inst-next 42.62 lengths 36.33 -> C1 9.37 C3 7.99.
- Inline long-mode x87 placements all cost long streams 3-5% (out-l1, out-g1, out-g3, out-l3); rejected.
- 86488ed: compact view/plain path x87 (plain_name/parts/fields), all legacy readers take x87 heads; long-mode x87 + WAIT
  apart (other_inst, extended, extended_summary, read.rs extended*), HEADS x87+9B. Inline loops byte-identical to 75f4f76.
- Standing out-lstand: floating64 inst-next 41.46 -> 5.95 (C1 1.26-1.30 MISS), lengths 35.34 -> 3.97 (C3 0.83-0.87 MISS);
  floating16/32 compact 10.61->4.45, 9.21->3.78. Others unchanged.
- C6 out-lc6: floating64 C+f 53.76 -> 17.52 (vis 41.77, full 52.73) 0.40-0.42/0.33; C/Rust 1.07-1.11.
- Zydis stage: compact+operands 27.44/24.76/28.66 vs visible 37.68/33.29/41.77.
- a1d4d1d docs. fullcheck x87long running.
- final a1d4d1d+doc commit; fullcheck x87long all rc=0, 1894 tests.

# Round 3 (cache groups) from 46f289b (merge e5a6884)
- k1 APART-bit switch: cpp 1.035, floating64 C1 1.039 -> rejected.
- 35443f3 step 5: 32-member groups (GROUP=32, CAPACITY 2048); loops differ only by 2 mask constants; long streams 0.985-1.001;
  floating64 C1 1.015; + exact_len routing (lengths -5%).
- k4 out-of-line 66 reader in cursor: holdout 1.031, cpp 1.017 ... rejected.
- 985fb06 step 6: length chains apart_len (66, alignment, x87 apart): floating64 C3 0.672; long lengths 0.85-0.96.
- Standing 46f289b->985fb06: floating64 C1 0.97-1.03 (straddles), C3 0.64-0.68; long records unchanged.
- C6 rebuilt main libs with RUSTUP_TOOLCHAIN=1.100.1 (earlier c-main/c-main2 were rustc 1.98.0!) -> X87.md corrected.
- dfc47c8 docs; fullcheck x87cache running.

# Round 4 (lead 66, statics) from 9e19e18 (merge 896c3e1)
- p1 exit + out-of-line opsize head + second finish: long records 1.05-1.15 slower -> rejected.
- 7c1674a step 7: LEADS[0x66] = VECTOR only (no code change): raw 0.986-1.002; floating64 C1 0.997 (0.956-1.027).
- statics: all seven (incl CACHE, WIDTHS) -> address32 summary +17-22%; no CACHE/WIDTHS -> sse records +1.7%;
  X87_HEADS+HEADS+ADDRESS_SIB -> 32-bit summaries +2.3-2.5%. None kept. Patches: statics-s1.patch, statics-s3.patch.
- standing out-pstand: floating64 C1 0.96-1.03; long records equal or faster.
- 04e3b23 docs; fullcheck x87lead running.

# Round 5 (out-of-line reader) from 9b449c0 (merge 1e77f32) -- not closed
- o-t2 small-frame other_inst (opsize_full + alignment, rest out of line): loops byte-identical; 66 shape 39.9 -> 37.5 cyc;
  floating64 23.8 -> 23.7 cyc; 10 pairs: floating64 C1 0.993 (0.958-1.036), raw 0.998; long raw 0.999-1.010 (placement).
- o-t3 Option slot + len in register: loops changed, floating64 25.0 cyc. o-t5 (Inst, usize) return: mixed 42.5 cyc. Rejected.
- e8a2bc2: X87.md fifth section, ool-small-frame.patch. No product change, no fullcheck.
- 1f125ad step 8 small frame kept; fullcheck x87frame all rc=0; docs 2ae... final
