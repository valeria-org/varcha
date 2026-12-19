#!/bin/bash
# The packed-record benchmark on the x87 streams, which it lists under the names of
# its two compiler streams (boundaries from iced), alternated with c_bench.
set -u
export MAXLOAD=80
export OUT=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/gates/out-fp
G=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/gates
R=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
W=/home/claude/projects/varcha-ws/varcha-zydis
V=/home/claude/projects/varcha-ws/varcha
L=$W/target/zydis-main-c6/legacy
for r in 1 2 3 4 5 6; do
  for s in floating16 floating32; do
    $R cbench-$s-$r 6 -- $G/bin-c6m/c_bench $L/$s.bin 7 300000 ${s: -2} || exit 1
  done
  (cd $V && $R inst-$r 6 -- env VARCHA_BENCH_STREAMS=compiler16,compiler32 $G/bin-c6m/varcha-inst-bench target/inputs 5 300000 $G/fp-as-compiler) || exit 1
done
echo all-done
