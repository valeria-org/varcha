#!/bin/bash
# C6 follow-up: C batch on the 16- and 32-bit streams of the Zydis comparison, core 6.
set -u
export MAXLOAD=80
export OUT=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/gates/out-legacy
G=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/gates
R=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
W=/home/claude/projects/varcha-ws/varcha-zydis
V=/home/claude/projects/varcha-ws/varcha
L=$W/target/zydis-main-c6/legacy
CORE=${CORE:-6}
for r in 1 2 3; do
  (cd $V && $R inst-$r $CORE -- $G/bin-c6m/varcha-inst-bench target/inputs 5 300000 target/inputs-vector target/inputs-legacy) || exit 1
  for s in address16 arithmetic16 branch16 compiler16 floating16 address32 arithmetic32 branch32 compiler32 floating32; do
    $R cbench-$s-$r $CORE -- $G/bin-c6m/c_bench $L/$s.bin 7 300000 ${s: -2} || exit 1
  done
done
echo all-done
