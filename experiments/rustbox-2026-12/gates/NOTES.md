# Gates re-run on current main (28e66ec), rustbox, 15 December 2026

Worktree: /home/claude/projects/varcha-ws/varcha-zydis, branch owner/gates-rerun.
Cores: timing on P-cores 6 (and 7); builds on 8-19. CARGO_INCREMENTAL=0 everywhere.
Runner: scratchpad/bench/run.sh with MAXLOAD=80, OUT=scratchpad/gates/out.
Note: run.sh's sudo resets the environment; pass VARCHA_* through `env` in the command.

## Plan
- Build at 28e66ec: c4 bins, c5, inst bench, libvarcha.so + c_bench (target/bench-ni).
- Reference build at 5905e5a (0.1 freeze, where C4 was declared passing) in target/ref-5905e5a,
  for format_equal / encode_digest / relocate_digest baselines and A/B pairs.
- Zydis: run.py builds into target/zydis-main-c4 and target/zydis-main-c6.
- Capstone 6.0.0-Alpha11 (mishegos checkout b2bf632): try cmake out of tree into target/capstone-build.

## Log
- 14:44 builds at 28e66ec (target/bench-ni) and 5905e5a (target/ref-5905e5a, iced via symlink target/iced) done; bins copied to gates/bin-main, gates/bin-ref.
- Zydis run.py C6 gate (17 streams) and C4 gate pass at 28e66ec; checks.csv, c4-checks.csv, c4-encodings.csv identical to benchmarks/zydis/rustbox/.
- Capstone 6.0.0-Alpha11 (b2bf632) builds out of tree in seconds (cmake, clang -O3, AArch64 only, target capstone_shared) into target/capstone-build; mishegos tree status unchanged, no file newer than stamp.
- C5 harness: capstone.rs now reads cs_version and uses Capstone 6's cs_insn layout (alias_id) and CS_OPT_ON=1. Probe: Capstone 6 rejects 0 on six fixed streams; inv-base 2568, inv-simd 600, inv-sve 1120, inv-sme 1915.
- 14:50 started time.sh (phases c4 zc4 c5 cs c6 zc6) on core 6, load ~5.
- 14:47-14:52 timing done on core 6, load 2.3-4.7 (others idle). Phases: c4 pairs (5905e5a A vs 28e66ec B), zc4 x3, c5 pairs (5ef5964 A vs B), capstone x3, c6 rotations x3 (+sse/avx/evex c_bench), zc6 x2.
- Results: C4 gate rows all < iced (max 0.98 info-inst backend); Zydis max 0.944 (mixed GAS) -> no extra pairs needed. C5: compact/farm max 0.945 (sme), record+print/farm+print max 0.88, /llvm max 0.28; capstone 337-499 ns (no detail), record+print/capstone <= 0.20. C6: C batch/Rust inst 0.89-1.06 (7 streams); C+fields/Zydis visible 0.34-0.51, /full 0.30-0.45.
- Equality at 28e66ec vs 5905e5a: encode lines+summaries identical (also = sixth-round m4 at c598cab, total 0ab963f50cdf87a3), 141,503,378 packed comparisons 0 differ; format_equal all 523,962 decodes match 5905e5a, 494,838 packed 0 differ; relocate digests identical, relocate_compare 0 unexplained, output identical.
- eq/ref/fmt kept as the 5905e5a listing baseline (673 MB); eq/main/fmt deleted.
- READMEs: new section "rustbox, current main, 15 December 2026" in benchmarks/c4, benchmarks/arm/c5 (before the printing round / sixth round), benchmarks/zydis (appended, CRLF kept).
- Raw outputs committed: benchmarks/arm/c5/results/main-28e66ec, benchmarks/zydis/rustbox/main-28e66ec (paths in cmd lines shortened).
- Commit 9a2481c on owner/gates-rerun (not pushed). Verdict: C4, C5, C6 hold on rustbox at 28e66ec.
- Left in place (regenerable): target/ref-5905e5a (+ symlink target/iced), target/bench-ni, target/capstone-build, target/zydis-main-c4, target/zydis-main-c6; gates/eq/ref (5905e5a listing baseline).
- 15:00 follow-up (coordinator): merged main 04af33c (0597917). c_bench gained optional MODE arg (16/32/64; IP 0x1000/0x401000/0x140001000). libvarcha.so byte-identical to 28e66ec build.
- Legacy runs: out-legacy (3 rotations, load 16.7-18.6, clock shift after rotation 1), out-legacy2 (6 alternations with Zydis --rerun, load 13-15.6), out-fp (6 rotations, floating streams linked as compiler16/32 in gates/fp-as-compiler for the inst bench, load 7-8.8).
- Result: 8 integer legacy streams pass (C/vis 0.31-0.59, C/full 0.26-0.46, C/Rust 0.84-1.13 alternated; protocol set had address16 1.24 from clock change). floating16/32 miss: best/best 1.45/1.43x visible, 1.12/1.10x full; C/Rust 1.14-1.16 and 1.13-1.20.
- Commit d551c5c (not pushed).
