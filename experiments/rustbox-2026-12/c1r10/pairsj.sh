#!/bin/bash
# pairsj.sh PREFIX N A_BIN B_BIN [CORE]: N alternating pairs, jobs from $JOBS (default iced,yaxpeax,inst-next), rounds $ROUNDS (default 11)
P=$1; N=$2; A=$3; B=$4; CORE=${5:-3}
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad
I=/home/claude/projects/varcha-ws/varcha/target
export MAXLOAD=${MAXLOAD:-80}
export OUT=${OUT:-$S/c1r10/out}
R=${ROUNDS:-11}; J=${JOBS:-iced,yaxpeax,inst-next}
run() { $S/bench/run.sh $1 $CORE -- env VARCHA_BENCH_JOBS=$J $2 $I/inputs $R 300000 $I/inputs-vector $I/inputs-legacy /home/claude/projects/varcha-ws/varcha-c1/target/inputs-x87; }
for k in $(seq 1 $N); do
  if [ $((k % 2)) = 1 ]; then run $P-${k}a $A; run $P-${k}b $B; else run $P-${k}b $B; run $P-${k}a $A; fi
done
echo pairs-done
