#!/bin/bash
# c6.sh N : N rotations of c_bench (17 streams), the packed-record `inst` job, and Zydis --rerun 16 rounds, core 3
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad
C=$S/c1r10/c6
W=/home/claude/projects/varcha-ws/varcha-c1
I=/home/claude/projects/varcha-ws/varcha/target
X=$W/target/inputs-x87
export MAXLOAD=80 OUT=$C
cd $W
cb() {
  for s in mixed backend cpp holdout; do $S/bench/run.sh cb-$s-$1 3 -- $W/target/c_bench $I/inputs/$s.bin 7 300000 64; done
  for s in sse avx evex; do $S/bench/run.sh cb-$s-$1 3 -- $W/target/c_bench $I/inputs-vector/$s.bin 7 300000 64; done
  for s in address16 arithmetic16 branch16 compiler16 floating16; do $S/bench/run.sh cb-$s-$1 3 -- $W/target/c_bench $X/$s.bin 7 300000 16; done
  for s in address32 arithmetic32 branch32 compiler32 floating32; do $S/bench/run.sh cb-$s-$1 3 -- $W/target/c_bench $X/$s.bin 7 300000 32; done
}
rs() { $S/bench/run.sh inst-$1 3 -- env VARCHA_BENCH_JOBS=inst $S/c1r10/bin/bench-s52 $I/inputs 5 300000 $I/inputs-vector $I/inputs-legacy $X; }
zy() { $S/bench/run.sh zy-$1 3 -- python3 -I -B benchmarks/zydis/run.py --rerun --out target/zydis-c1final --rounds 16 && cp target/zydis-c1final/medians.csv $C/medians-$1.csv && cp target/zydis-c1final/samples.csv $C/samples-$1.csv; }
for r in $(seq 1 $1); do
  if [ $((r % 2)) = 1 ]; then cb r$r; rs r$r; zy r$r; else zy r$r; rs r$r; cb r$r; fi
done
echo c6-done
