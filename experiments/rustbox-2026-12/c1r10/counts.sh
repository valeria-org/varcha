#!/bin/bash
# counts.sh NAME : instructions/cycles/branch misses per record, shapes binary (inst-next, summary) and bench binary (inst-next), core 4
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r10
cd $S
for j in inst-next summary; do ./cnt.sh bin/shapes-$1 $j 4 > counts-$1-$j.txt 2>&1; done
./cntb.sh bin/bench-$1 inst-next 4 mixed backend cpp holdout sse avx evex address16 arithmetic16 branch16 compiler16 address32 arithmetic32 branch32 compiler32 > counts-$1-bench.txt 2>&1
echo done > counts-$1.done
