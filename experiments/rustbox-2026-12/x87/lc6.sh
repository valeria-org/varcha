#!/bin/bash
# C6 on the x87 streams (and the 16/32-bit compiler streams as controls): c_bench of main and of
# the end state, the packed-record benchmark of both, and a fresh Zydis run (run.py --rerun), per rotation.
set -u
export MAXLOAD=80
export OUT=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/x87/out-lc6
X=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/x87
R=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
W=/home/claude/projects/varcha-ws/varcha-c4
V=/home/claude/projects/varcha-ws/varcha/target
I=$W/target/inputs-x87
L=$W/target/zydis-x87/legacy
ST=compiler16,floating16,compiler32,floating32,floating64
cbench() { # side
  for s in compiler16 floating16 compiler32 floating32 floating64; do
    $R c-$1-$s-$r 6 -- $X/c-${1}2/c_bench $L/$s.bin 7 300000 ${s: -2} || exit 1
  done
}
rust() { # side bindir
  $R inst-$1-$r 6 -- env VARCHA_BENCH_STREAMS=$ST VARCHA_BENCH_JOBS=inst,inst-next,iced,yaxpeax $2/varcha-inst-bench $V/inputs 5 300000 $V/inputs-vector $V/inputs-legacy $I || exit 1
}
for r in 1 2 3; do
  if [ $((r % 2)) -eq 1 ]; then
    cbench main; cbench end; rust main $X/l-main; rust end $X/l-end
  else
    cbench end; cbench main; rust end $X/l-end; rust main $X/l-main
  fi
  $R zydis-$r 6 -- python3 -I -B $W/benchmarks/zydis/run.py --rerun --out $W/target/zydis-x87 --rounds 16 || exit 1
  cp $W/target/zydis-x87/medians.csv $OUT/zydis-medians-$r.csv
  cp $W/target/zydis-x87/samples.csv $OUT/zydis-samples-$r.csv
done
echo all-done
