#!/bin/bash
# confirm.sh: independent reading of merged main (8abf4e5) on core 3.
# Part 1: 10 alternating pairs of every job (5 rounds), base 1069bb3 (a) and main (b).
# Part 2: 30 gate runs of main (iced, yaxpeax, inst-next, 11 rounds).
set -u
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1confirm
R=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
W=/home/claude/projects/varcha-ws/varcha-c1/target
IN="$W/inputs-vector $W/inputs-legacy $W/inputs-x87"
export MAXLOAD=4
for k in $(seq 1 10); do
  if [ $((k % 2)) -eq 1 ]; then o="a b"; else o="b a"; fi
  for s in $o; do
    if [ $s = a ]; then B=$C/bin-base; else B=$C/bin-main; fi
    OUT=$C/out-pairs $R $s-$k 3 -- $B/varcha-inst-bench $W/inputs 5 300000 $IN || exit 1
  done
done
for k in $(seq 1 30); do
  OUT=$C/out-gate $R g-$k 3 -- env VARCHA_BENCH_JOBS=iced,yaxpeax,inst-next $C/bin-main/varcha-inst-bench $W/inputs 11 300000 $IN || exit 1
done
echo all-done
