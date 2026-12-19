#!/bin/bash
# pairsj.sh PREFIX N A_BIN B_BIN : N alternating pairs on core 3, jobs from $JOBS, rounds $ROUNDS
P=$1; N=$2; A=$3; B=$4
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench
I=/home/claude/projects/varcha-ws/varcha/target
export MAXLOAD=${MAXLOAD:-80}
R=${ROUNDS:-11}; J=${JOBS:-iced,yaxpeax,inst-next}
run() { $S/run.sh $1 3 -- env VARCHA_BENCH_JOBS=$J $2 $I/inputs $R 300000 $I/inputs-vector $I/inputs-legacy; }
for k in $(seq 1 $N); do
  if [ $((k % 2)) = 1 ]; then run $P-${k}a $A; run $P-${k}b $B; else run $P-${k}b $B; run $P-${k}a $A; fi
done
echo pairs-done
