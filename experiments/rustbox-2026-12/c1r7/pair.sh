#!/bin/bash
# pair.sh LABEL PAIRS STREAMS JOBS ROUNDS BIN_A BIN_B : alternating runs A B, B A, A B ... on core 3
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad
R=$S/bench/run.sh
L=$1; N=$2; ST=$3; JO=$4; RO=$5; A=$6; B=$7
T=/home/claude/projects/varcha-ws/varcha/target
cd /home/claude/projects/varcha-ws/varcha-c1
for i in $(seq 1 $N); do
  if [ $((i % 2)) = 1 ]; then order="a b"; else order="b a"; fi
  for x in $order; do
    if [ $x = a ]; then bin=$A; else bin=$B; fi
    MAXLOAD=80 $R c1r7-$L-$x$i 3 -- env VARCHA_BENCH_STREAMS=$ST VARCHA_BENCH_JOBS=$JO $bin $T/inputs $RO 300000 $T/inputs-vector $T/inputs-legacy
  done
done
python3 $S/c1r7/pairtab.py "$S/bench/out" "c1r7-$L" "$N"
