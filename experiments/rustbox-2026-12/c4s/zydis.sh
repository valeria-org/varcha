#!/bin/bash
# Zydis C4 rows against Varcha at the round's final commit, core 5.
set -u
export MAXLOAD=80
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad
R=$S/bench/run.sh
W=/home/claude/projects/varcha-ws/varcha-c4
IN=/home/claude/projects/varcha-ws/varcha/target/inputs
for n in 1 2 3; do
  $R c4s-zydis-r$n 5 -- python3 -I -B $W/benchmarks/zydis/run.py --rerun --out $W/target/zydis-c4s --rounds 16 || exit 1
  cp $W/target/zydis-c4s/c4-medians.csv $W/target/zydis-c4s/recheck-medians-r$n.csv
  $R c4s-zvarcha-r$n 5 -- env VARCHA_C4_ONLY=format-intel-inst,format-gas-inst,encode-inst $S/c4s/bin-final/varcha-c4 $IN 5 200000 || exit 1
done
echo done
