#!/bin/bash
# Three alternating pairs (A B, B A, A B) of the start and final benchmark binaries on core 3.
cd /home/claude/projects/varcha-ws/varcha-c1 || exit 1
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench
I=/home/claude/projects/varcha-ws/varcha/target
A=${A:-target/bin/base-inst}; B=${B:-target/bin/final-inst}; P=${P:-c1r8-pair}
export MAXLOAD=${MAXLOAD:-80}
run() { $S/run.sh $1 3 -- $2 $I/inputs 5 300000 $I/inputs-vector $I/inputs-legacy; }
run $P-1a $A; run $P-1b $B
run $P-2b $B; run $P-2a $A
run $P-3a $A; run $P-3b $B
echo pairs-done
