#!/bin/bash
set -u
export MAXLOAD=80
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad
R=$S/bench/run.sh
IN=/home/claude/projects/varcha-ws/varcha/target/inputs
pair() { # TAG ONLY A B
  local T=$1 O=$2 A=$S/c4s/bin-$3 B=$S/c4s/bin-$4
  local E=""; [ "$O" != "-" ] && E="VARCHA_C4_ONLY=$O"
  $R c4s-$T-a1 5 -- env $E $A/varcha-c4 $IN 5 200000
  $R c4s-$T-b1 5 -- env $E $B/varcha-c4 $IN 5 200000
  $R c4s-$T-b2 5 -- env $E $B/varcha-c4 $IN 5 200000
  $R c4s-$T-a2 5 -- env $E $A/varcha-c4 $IN 5 200000
  $R c4s-$T-a3 5 -- env $E $A/varcha-c4 $IN 5 200000
  $R c4s-$T-b3 5 -- env $E $B/varcha-c4 $IN 5 200000
}
pair step1 relocate,relocate-bytes base s3b
pair step2 format-fast-inst,format-fast s3b head1
pair step3 relocate,relocate-bytes head1 r4
pair fin - base final
JOBS=fast,gas,intel,masm,nasm,encode,relocate,iced-fast,iced-gas,iced-intel,iced-masm,iced-nasm,iced-encode,iced-relocate-bytes
$R c4s-fin-count-b 5 -- $S/c4s/bin-final/c4count $IN mixed,backend,cpp,holdout $JOBS 10 3
$R c4s-fin-count-r4 5 -- $S/c4s/bin-r4/c4count $IN mixed,backend,cpp,holdout relocate 10 3
echo done
