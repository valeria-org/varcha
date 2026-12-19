#!/bin/bash
# Re-time Zydis C4 rows against Varcha at 9be884f (after the fourth C4 round), core 6.
set -u
export MAXLOAD=80
R=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
W=/home/claude/projects/varcha-ws/varcha-zydis
V=/home/claude/projects/varcha-ws/varcha
for n in 1 2 3; do
  $R zr-zydis-c4-r$n 6 -- python3 -I -B $W/benchmarks/zydis/run.py --rerun --out $W/target/zydis-rustbox-c4 --rounds 16 || exit 1
  cp $W/target/zydis-rustbox-c4/c4-medians.csv $W/target/zydis-rustbox-c4/recheck-medians-r$n.csv
  $R zr-varcha-c4-r$n 6 -- env VARCHA_C4_ONLY=format-intel-inst,format-gas-inst,encode-inst $V/target/bench-final/release/varcha-c4 $V/target/inputs 5 200000 || exit 1
done
echo done
