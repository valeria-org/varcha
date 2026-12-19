#!/bin/bash
# Final timed runs for the Zydis C4/C6 rows on core 6 (owner/zydis).
set -u
export MAXLOAD=80
R=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
W=/home/claude/projects/varcha-ws/varcha-zydis
V=/home/claude/projects/varcha-ws/varcha
$R zydis-c6-r1 6 -- python3 -I -B $W/benchmarks/zydis/run.py --rerun --out $W/target/zydis-rustbox-c6 --rounds 16 || exit 1
cp $W/target/zydis-rustbox-c6/samples.csv $W/target/zydis-rustbox-c6/samples-r1.csv
cp $W/target/zydis-rustbox-c6/medians.csv $W/target/zydis-rustbox-c6/medians-r1.csv
for n in 1 2 3; do
  $R zydis-c4-r$n 6 -- python3 -I -B $W/benchmarks/zydis/run.py --rerun --out $W/target/zydis-rustbox-c4 --rounds 16 || exit 1
  cp $W/target/zydis-rustbox-c4/c4-samples.csv $W/target/zydis-rustbox-c4/c4-samples-r$n.csv
  cp $W/target/zydis-rustbox-c4/c4-medians.csv $W/target/zydis-rustbox-c4/c4-medians-r$n.csv
  $R varcha-c4-r$n 6 -- env VARCHA_C4_ONLY=format-intel-inst,format-gas-inst,encode-inst $V/target/bench-ni/release/varcha-c4 $V/target/inputs 5 200000 || exit 1
done
$R zydis-c6-r2 6 -- python3 -I -B $W/benchmarks/zydis/run.py --rerun --out $W/target/zydis-rustbox-c6 --rounds 16 || exit 1
cp $W/target/zydis-rustbox-c6/samples.csv $W/target/zydis-rustbox-c6/samples-r2.csv
cp $W/target/zydis-rustbox-c6/medians.csv $W/target/zydis-rustbox-c6/medians-r2.csv
echo done
