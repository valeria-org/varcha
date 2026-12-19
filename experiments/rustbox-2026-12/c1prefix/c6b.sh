#!/bin/bash
# c6b.sh : three rotations of c_bench (floating64, mixed, compiler32, cpp) and the Rust loops, 1069bb3 and the end
set -u
export MAXLOAD=80
export OUT=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix/out-c6b
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
R=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
W=/home/claude/projects/varcha-ws/varcha-c1/target
cb() { for s in floating64:inputs-x87:64 mixed:inputs:64 cpp:inputs:64 compiler32:inputs-x87:32; do IFS=: read n d m <<< "$s"; $R c-$1-$n-$r 3 -- $C/c-$1/c_bench $W/$d/$n.bin 7 300000 $m || exit 1; done; }
rust() { $R inst-$1-$r 3 -- env VARCHA_BENCH_STREAMS=floating64,mixed,cpp,compiler32 VARCHA_BENCH_JOBS=inst,inst-next,iced,yaxpeax $C/bin-$1/varcha-inst-bench $W/inputs 5 300000 $W/inputs-vector $W/inputs-legacy $W/inputs-x87 || exit 1; }
for r in 1 2 3; do
  if [ $((r % 2)) -eq 1 ]; then cb base; cb end; rust base; rust end; else cb end; cb base; rust end; rust base; fi
done
echo all-done
