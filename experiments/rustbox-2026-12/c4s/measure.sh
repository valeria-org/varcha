#!/bin/bash
# Paired harness runs base vs head on core 5, then counter runs, then Zydis rows.
set -u
export MAXLOAD=80
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad
R=$S/bench/run.sh
IN=/home/claude/projects/varcha-ws/varcha/target/inputs
A=$S/c4s/bin-base
B=$S/c4s/bin-$1
T=$2
# A B, B A, A B
$R c4s-$T-a1 5 -- $A/varcha-c4 $IN 5 200000
$R c4s-$T-b1 5 -- $B/varcha-c4 $IN 5 200000
$R c4s-$T-b2 5 -- $B/varcha-c4 $IN 5 200000
$R c4s-$T-a2 5 -- $A/varcha-c4 $IN 5 200000
$R c4s-$T-a3 5 -- $A/varcha-c4 $IN 5 200000
$R c4s-$T-b3 5 -- $B/varcha-c4 $IN 5 200000
JOBS=fast,gas,intel,masm,nasm,encode,relocate,iced-fast,iced-gas,iced-intel,iced-masm,iced-nasm,iced-encode,iced-relocate-bytes
$R c4s-$T-count-a 5 -- $A/c4count $IN mixed,backend,cpp,holdout $JOBS 10 3
$R c4s-$T-count-b 5 -- $B/c4count $IN mixed,backend,cpp,holdout $JOBS 10 3
echo done
