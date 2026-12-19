#!/bin/bash
# Timed runs for C4, C5 and C6 on current main, P-core 6, through the shared runner.
set -u
export MAXLOAD=80
export OUT=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/gates/out
G=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/gates
R=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
W=/home/claude/projects/varcha-ws/varcha-zydis
V=/home/claude/projects/varcha-ws/varcha
IN=$V/target/inputs
CORE=${CORE:-6}
A5=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/c5-main-5ef5964
PHASES=${PHASES:-c4 zc4 c5 cs c6 zc6}
for phase in $PHASES; do
case $phase in
c4) # iced rows: 5905e5a (A) against 28e66ec (B), A B, B A, A B, every job
  for p in "a1 ref" "b1 main" "b2 main" "a2 ref" "a3 ref" "b3 main"; do
    set -- $p
    $R c4-$1 $CORE -- $G/bin-$2/varcha-c4 $IN 5 200000 || exit 1
  done ;;
zc4) # Zydis rows: Zydis and varcha-c4 alternated three times
  for n in 1 2 3; do
    $R zc4-zydis-r$n $CORE -- python3 -I -B $W/benchmarks/zydis/run.py --rerun --out $W/target/zydis-main-c4 --rounds 16 || exit 1
    cp $W/target/zydis-main-c4/c4-samples.csv $W/target/zydis-main-c4/c4-samples-r$n.csv
    cp $W/target/zydis-main-c4/c4-medians.csv $W/target/zydis-main-c4/c4-medians-r$n.csv
    $R zc4-varcha-r$n $CORE -- env VARCHA_C4_ONLY=format-intel-inst,format-gas-inst,encode-inst $G/bin-main/varcha-c4 $IN 5 200000 || exit 1
  done ;;
c5) # 5ef5964 (A) against 28e66ec (B), A B, B A, A B
  J=VARCHA_C5_JOBS=compact,record,print,record+print,farm,farm+print,llvm
  for p in "a1 $A5" "b1 $G/bin-main/c5" "b2 $G/bin-main/c5" "a2 $A5" "a3 $A5" "b3 $G/bin-main/c5"; do
    set -- $p
    (cd $V && $R c5-$1 $CORE -- env $J $2 target/a64-oracle/a64 7 300000) || exit 1
  done ;;
cs) # Capstone 6.0.0-Alpha11 row, three runs
  J=VARCHA_C5_JOBS=record,record+print,farm+print,llvm,capstone,capstone+detail
  for n in 1 2 3; do
    (cd $V && $R c5-capstone-r$n $CORE -- env $J $G/bin-main/c5 target/a64-oracle/a64 7 300000 --capstone $W/target/capstone-build/libcapstone.so.6) || exit 1
  done ;;
c6) # Rust packed loop and C batch, three rotations
  for r in 1 2 3; do
    (cd $V && $R inst-$r $CORE -- $G/bin-main/varcha-inst-bench target/inputs 5 300000 target/inputs-vector target/inputs-legacy) || exit 1
    for s in mixed backend cpp holdout; do
      $R cbench-$s-$r $CORE -- $G/bin-main/c_bench $IN/$s.bin 7 300000 || exit 1
    done
    for s in sse avx evex; do
      $R cbench-$s-$r $CORE -- $G/bin-main/c_bench $V/target/inputs-vector/$s.bin 7 300000 || exit 1
    done
  done ;;
zc6) # Zydis decoder stages, all 17 streams, two runs
  for n in 1 2; do
    $R zc6-r$n $CORE -- python3 -I -B $W/benchmarks/zydis/run.py --rerun --out $W/target/zydis-main-c6 --rounds 16 || exit 1
    cp $W/target/zydis-main-c6/samples.csv $W/target/zydis-main-c6/samples-r$n.csv
    cp $W/target/zydis-main-c6/medians.csv $W/target/zydis-main-c6/medians-r$n.csv
  done ;;
esac
echo "phase $phase done $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)"
done
echo all-done
