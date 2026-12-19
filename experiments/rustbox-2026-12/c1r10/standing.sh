#!/bin/bash
# standing.sh PREFIX A_BIN B_BIN : 3 alternating pairs of every job, 5 rounds, core 3
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad
I=/home/claude/projects/varcha-ws/varcha/target
export MAXLOAD=80 OUT=$S/c1r10/out
run() { $S/bench/run.sh $1 3 -- $2 $I/inputs 5 300000 $I/inputs-vector $I/inputs-legacy /home/claude/projects/varcha-ws/varcha-c1/target/inputs-x87; }
P=$1; A=$2; B=$3
for k in 1 2 3; do
  if [ $((k % 2)) = 1 ]; then run $P-${k}a $A; run $P-${k}b $B; else run $P-${k}b $B; run $P-${k}a $A; fi
done
echo standing-done
