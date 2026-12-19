#!/bin/bash
# cnt.sh BIN JOB CORE [STREAMS...] -> per-record counts
D=$(dirname $0); BIN=$1; JOB=$2; CORE=$3; shift 3
I=/home/claude/projects/varcha-ws/varcha/target
STREAMS=${@:-mixed backend cpp holdout sse avx evex address16 arithmetic16 branch16 compiler16 address32 arithmetic32 branch32 compiler32}
for s in $STREAMS; do
  case $s in
    mixed) f=$I/inputs/$s.bin; m=64; p="1000 20000";;
    backend|cpp|holdout) f=$I/inputs/$s.bin; m=64; p="10 200";;
    sse|avx|evex) f=$I/inputs-vector/$s.bin; m=64; p="1000 20000";;
    *16) f=$I/inputs-legacy/$s.bin; m=16; p="1000 20000";;
    *32) f=$I/inputs-legacy/$s.bin; m=32; p="1000 20000";;
  esac
  $D/count2.sh $BIN $JOB $m @$f $CORE $p
done
