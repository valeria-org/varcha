#!/bin/bash
# C6 again with every library built by rustc 1.100.1: c019428 and 75f4f76 (the earlier rounds'
# starts, whose libraries were first built by 1.98.0 outside varcha-ws) and the end, against Zydis.
set -u
export MAXLOAD=80
export OUT=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/x87/out-kc6
X=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/x87
R=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
W=/home/claude/projects/varcha-ws/varcha-c4
V=/home/claude/projects/varcha-ws/varcha/target
I=$W/target/inputs-x87
L=$W/target/zydis-x87/legacy
ST=compiler16,floating16,compiler32,floating32,floating64
cb() { # tree dir
  for s in compiler16 floating16 compiler32 floating32 floating64; do
    $R c-$1-$s-$r 6 -- $2/c_bench $L/$s.bin 7 300000 ${s: -2} || exit 1
  done
}
rust() { # tree bindir
  $R inst-$1-$r 6 -- env VARCHA_BENCH_STREAMS=$ST VARCHA_BENCH_JOBS=inst,inst-next,iced,yaxpeax $2/varcha-inst-bench $V/inputs 5 300000 $V/inputs-vector $V/inputs-legacy $I || exit 1
}
for r in 1 2 3; do
  if [ $((r % 2)) -eq 1 ]; then
    cb c019428 $X/c-c019428; cb 75f4f76 $X/c-75f4f76; cb end $X/c-end3
    rust c019428 $X/bin-main; rust 75f4f76 $X/l-main; rust end $X/k-t3
  else
    cb end $X/c-end3; cb 75f4f76 $X/c-75f4f76; cb c019428 $X/c-c019428
    rust end $X/k-t3; rust 75f4f76 $X/l-main; rust c019428 $X/bin-main
  fi
  $R zydis-$r 6 -- python3 -I -B $W/benchmarks/zydis/run.py --rerun --out $W/target/zydis-x87 --rounds 16 || exit 1
  cp $W/target/zydis-x87/medians.csv $OUT/zydis-medians-$r.csv
  cp $W/target/zydis-x87/samples.csv $OUT/zydis-samples-$r.csv
done
echo all-done
