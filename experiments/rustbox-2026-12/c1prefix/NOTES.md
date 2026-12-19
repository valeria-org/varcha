# C1 prefixed long-mode heads (owner/c1-prefix), 15 Dec 2026

Worktree /home/claude/projects/varcha-ws/varcha-c1, branch owner/c1-prefix from main 1069bb3.
Steps from 53. Inputs: target/inputs-x87 regenerated (11 streams, digests match streams.csv; floating64 57b8638a).

## Tools (this dir)
- bld.sh LABEL: CARGO_INCREMENTAL=0, target/bench-ni, taskset 8-19, copies bench + shapes to bin-LABEL, prints rustc version.
- disasm_fn.py BIN SYMBOL [OUT]: normalized disassembly of one function.
- cnt.py BIN_DIR CORE BITS SHAPE|@stream...: instructions/cycles/branch-misses per record (shapes, SHAPES_COUNT).

## Base (1069bb3) per-record, shapes inst-next, core 7
| shape | instr | cycles |
|---|---:|---:|
| 89 0c 47 | 176.4 | 24.9 |
| 66 89 0c 47 | 246.7 | 37.7 |
| 45 03 14 4f | 176.8 | 25.3 |
| 66 45 03 14 4f | 248.7 | 36.2 |
| d9 ee FLDZ | 292.8 | 43.0 |
| de c1 | 150.9 | 22.9 |
| 48 89 c3 | 138.4 | 20.6 |
| 66 2e 0f 1f 84 0.. | 213.5 | 31.9 |
| 66 66 2e 0f 1f 84 0.. | 218.5 | 33.3 |
| floating64 | 156.5 | 23.9 |
| mixed | 140.8 | 21.4 |
| cpp | 142.9 | 33.9 (0.411 bm) |

floating64's out-of-line heads: 14 lead-66 (5 alignment 66+[2E] 0F 1F, 6 with REX 41/44, 3 without), 3 FLDZ.

## Design trials (cycles per record, bench binary, bcnt.py core 7; IN = inst-next, ST = facade stream)
| variant | f64 IN | mixed IN | cpp IN | mixed ST | cpp ST | c32 ST | b16 ST |
|---|---|---|---|---|---|---|---|
| base 1069bb3 | 24.1 (157.0 i) | 21.9 (140.9) | 34.2 (143.0) | 20.8 (150.7) | 34.3 | 19.8 | 23.3 |
| E1 inline opsize_full + own fill in decode_inst_len | 26.5 | 25.3 | | | | | |
| E1c same + cold_path | 26.6 | 25.7 | | | | | |
| E3 66 pre-path merged before SHORT_LENGTHS (x, at, rex, wide, variant) | 24.4 (163.7) | 22.2 (150.4) | 36.9 | | | | |
| E3b same, wide from variant (4 phis) | 23.1 (151.5) | 21.3 (137.8) | 33.9 | | | | |
| E3g E3b + summary instance byte-identical | 23.0 | 21.4 | 34.2 | 21.0 (154.1) | 35.3 | 20.9 | 25.1 |
| E3h E3g + cold_path on 66 | 23.1 | 21.4 | 34.3 | 20.9 | 35.2 | 20.1 | 24.7 |
| E3i lean 66 (x = w1 >> 8*is_rex, rex select) | 23.5 | 21.5 | 34.6 | 21.6 | 35.6 | 20.0 | 23.9 |

E1: separate fill copy spilled the short length and the window pointer (RA). E3 (5 merged values) spilled the
bytes pointer and position. E3b: fewer instructions on every long-mode stream (backend 143.9->140.5, evex 205.4->199.9).
Summary loop: identical to base only if the OPSIZE=false instance keeps `e.widths[usize::from(wide)]` (E3g).
Facade `stream` loop (all modes in one function) moves +-5% with any change: the open problem.

## Variant search (generator gen.py; A = 66 block body, B = cold hint on 66, C = x87 heads apart in the miss exit, D = alignment in the 66 exit)
A0 LEADS[b1]+VECTOR check+select(w2,w1); A1 LEADS[b1] no check; A2 rex select + x = w1 >> 8*is_rex; A3 rex select + select(w2,w1).
Base: IN f64 24.2 mixed 21.9 cpp 34.2 evex 29.3; ST mixed 21.0 cpp 34.0 c32 19.7 b16 23.3 f32 20.7 (cycles/record, core 7 alone)
| v | IN f64 | mixed | cpp | evex | ST mixed | cpp | c32 | b16 | f32 |
| A0B0C0 (E3g) | 23.0 | 21.4 | 34.2 | 28.4 | 21.1 | 35.0 | 21.0 | 25.2 | 21.8 |
| A2B1C1 | 23.2 | 21.6 | 34.3 | 28.9 | 20.9 | 34.4 | 19.8 | 23.7 | 20.2 |
| A2B0C1 | 23.0 | 21.3 | 34.0 | 28.7 | 21.1 | 35.0 | 20.5 | 23.5 | 20.0 |
| A3B0C1 | 23.1 | 21.5 | 34.5 | 28.5 | 21.2 | 35.0 | 20.7 | 23.5 | 20.4 |
| A3B1C1D1 | 22.7 | 21.1 | 33.8 | 28.0 | 21.5 | 34.7 | 19.7 | 23.6 | 20.6 |
| A2B1C1D1 | 23.2 | 21.2 | 33.9 | 28.5 | 21.4 | 34.6 | 19.8 | 23.7 | 20.5 |
| A2B0C1D1 | 22.6 | 21.2 | 34.6 | 28.1 | 21.9 | 34.7 | 19.7 | 24.1 | 21.0 |
(others in eval-*.txt / cv*.log). E4 (66 values from an out-of-line helper): mixed IN 24.6 - rejected.

## Step 53 = A3B1C1D1 (bin-s53, loops identical to bin-gA3B1C1D1)
Shapes (shapes binary): FLDZ 42.6->23.8 cyc, 66 89 0c 47 37.6->25.7, alignment 66 2e 0f 1f.. 31.9->24.1, 89 0c 47 24.8->23.6.
10 pairs vs base (out-s53, load ~1, core 3), raw inst-next: f64 0.935 avx 0.953 evex 0.961 mixed 0.967 sse 0.975 cpp 0.987
holdout 0.999 backend 1.000, 16/32 0.997-1.002. C1 f64 0.997 (0.963-1.026) -> 0.956 (0.901-0.973).
Facade stream raw: sse 1.060, mixed 1.023, address16 1.021, address32 1.023, compiler16 1.015; holdout 0.986, f32 0.988.
Summary and lengths loops byte-identical; 16/32 inst-next loops identical; other_inst(_rest) identical.

## Final-candidate measurements at 19:30 (s54 = steps 53+54)
Gate pairs (out-gate, 10 pairs, core 3): f64 C1 0.982 (0.956-1.020) -> 0.933 (0.903-0.969); inst-next raw all <= 1.007.
Standing (out-stand, core 6, concurrent with gate pairs): C1 end every run <= 0.96; f64 0.97-1.05 -> 0.90-0.95.
BUT mode-generic loops lose: `inst` job (decode_inst in a loop whose mode is a runtime value) +2..7% on long-mode
streams (f64 1.067, mixed 1.034, cpp 1.031); facade stream +1..3%; C batch on f64 unchanged (5.88 -> 5.88 ns).
Cycle counts (bcnt): inst f64 32.3 -> 34.3, mixed 29.3 -> 30.5, cpp 39.6 -> 41.5, sse 33.7 -> 34.9.
66-only variant gA3B1C0: inst-next f64 23.1 mixed 21.6 cpp 34.6; inst f64 31.6 mixed 28.5 cpp 40.0 sse 32.8;
stream mixed 20.9 sse 26.9 a16 25.1. -> the x87-apart (C1) and padding (D1) exits cost mode-generic loops ~+1.5 and ~+0.5 cycles.

## Steps kept (commits)
- 53 9070c5a: lead-66 heads (+padding, +x87 apart) in recognize_full::<OPSIZE=true> (plain_record). Pairs out-s53.
- 54 4c01f6c: SSE 66 records leave before the padding reader. Pairs out-s54 (vs 53).
- 55 f245c96: x87-apart exit removed from the head (cost mode-generic loops: inst job, facade, C batch). Pairs out-s55 (vs 54), gate55.
- 56 1934feb: x87 heads apart in other_inst's small frame; other_inst_rest drops its x87 test. Inline loops identical to 55. Pairs out-s56.
Final: gate pairs out-gate56 (f64 C1 1.014 -> 0.973 (0.947-0.991)); standing out-stand56 (f64 0.96-1.04 -> 0.97-0.98, every C1 run <= 0.98).
C batch (out-c6b): f64 5.97 -> 5.87 ns, +fields 15.77 -> 15.95; mixed 5.61 -> 5.29.
Mode-generic loops at the end: inst within 1.6% (counts), facade within 2.5% (counts).
Lesson: buildvars.sh overwrites the worktree source - never run it while checks.sh runs (the s55 checks were re-run).
Lesson: cargo fmt converts CRLF to LF here; restore CRLF afterwards.
- README section committed 3346db8. Fullcheck at 1934feb: all rc=0 (logs/full-c1prefix/summary.txt): verify 1898 passed,
  freestanding aarch64 2,042,712 / x86_64 1,908,352, C/C++ 507/512, ABI 6 303/119, Python 436, oracle 81e58656 0 diff,
  packed ok, 74 fuzz pass, 8 windows clippy rc=0.
