#!/bin/bash
# evalvar.sh NAME... : for each var/NAME.rs, install it as index.rs, eval.sh NAME; restores v0 at the end
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
F=/home/claude/projects/varcha-ws/varcha-c1/backends/x86/src/read/compact/index.rs
for v in "$@"; do cp $C/var/$v.rs $F; $C/eval.sh $v; done
cp $C/var/v0.rs $F
