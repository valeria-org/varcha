#!/bin/bash
# pair.sh TAG ONLY BIN_A BIN_B [PAIRS]: alternate A and B on core 7.
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad
IN=/home/claude/projects/varcha-ws/varcha/target/inputs
TAG=$1; ONLY=$2; A=$3; B=$4; N=${5:-3}
if [ "$ONLY" = "-" ]; then E=""; else E="VARCHA_C4_ONLY=$ONLY"; fi
for i in $(seq 1 $N); do
  MAXLOAD=80 $S/bench/run.sh c4-$TAG-a$i 7 -- env $E $A $IN 5 200000
  MAXLOAD=80 $S/bench/run.sh c4-$TAG-b$i 7 -- env $E $B $IN 5 200000
done
