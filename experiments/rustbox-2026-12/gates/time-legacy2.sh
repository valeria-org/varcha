#!/bin/bash
# C6 follow-up, supplementary: C batch, the packed-record benchmark on the eight
# legacy streams it has, and Zydis's decoder stages, alternated in one session.
set -u
export MAXLOAD=80
export OUT=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/gates/out-legacy2
G=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/gates
R=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
W=/home/claude/projects/varcha-ws/varcha-zydis
V=/home/claude/projects/varcha-ws/varcha
L=$W/target/zydis-main-c6/legacy
CORE=${CORE:-6}
ST=address16,arithmetic16,branch16,compiler16,address32,arithmetic32,branch32,compiler32
for r in 1 2 3 4 5 6; do
  for s in address16 arithmetic16 branch16 compiler16 floating16 address32 arithmetic32 branch32 compiler32 floating32; do
    $R cbench-$s-$r $CORE -- $G/bin-c6m/c_bench $L/$s.bin 7 300000 ${s: -2} || exit 1
  done
  (cd $V && $R inst-$r $CORE -- env VARCHA_BENCH_STREAMS=$ST $G/bin-c6m/varcha-inst-bench target/inputs 5 300000 target/inputs-legacy) || exit 1
  $R zc6-$r $CORE -- python3 -I -B $W/benchmarks/zydis/run.py --rerun --out $W/target/zydis-main-c6 --rounds 16 || exit 1
  cp $W/target/zydis-main-c6/medians.csv $W/target/zydis-main-c6/medians-s$r.csv
  cp $W/target/zydis-main-c6/samples.csv $W/target/zydis-main-c6/samples-s$r.csv
done
echo all-done
