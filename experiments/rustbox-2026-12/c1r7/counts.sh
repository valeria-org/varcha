#!/bin/bash
# counts.sh BIN CORE [JOBS] : instructions per record for all 15 streams
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r7
T=/home/claude/projects/varcha-ws/varcha/target
BIN=$1; CORE=$2; JOBS=${3:-inst-next summary}; P=${PASSES:-40}
for s in mixed backend cpp holdout sse avx evex address16 arithmetic16 branch16 compiler16 address32 arithmetic32 branch32 compiler32; do
  case $s in
    mixed) f=$T/inputs/mixed.bin; m=64;;
    backend|cpp|holdout) f=$T/inputs/$s.bin:${BYTES:-6000}; m=64;;
    sse|avx|evex) f=$T/inputs-vector/$s.bin; m=64;;
    *16) f=$T/inputs-legacy/$s.bin; m=16;;
    *32) f=$T/inputs-legacy/$s.bin; m=32;;
  esac
  for j in $JOBS; do
    printf "%-13s %-9s %s\n" $s $j "$($S/count.sh $BIN $m $j @$f $CORE $P)"
  done
done
