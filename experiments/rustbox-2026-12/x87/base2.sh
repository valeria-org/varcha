#!/bin/bash
# Baseline at 75f4f76 + floating64: three runs of every job on all 18 streams, core 6.
set -u
export MAXLOAD=80
export OUT=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/x87/out-lbase
X=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/x87
R=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench/run.sh
V=/home/claude/projects/varcha-ws/varcha/target
I=/home/claude/projects/varcha-ws/varcha-c4/target/inputs-x87
for r in 1 2 3; do
  $R main-$r 6 -- $X/l-main/varcha-inst-bench $V/inputs 5 300000 $V/inputs-vector $V/inputs-legacy $I || exit 1
done
echo all-done
