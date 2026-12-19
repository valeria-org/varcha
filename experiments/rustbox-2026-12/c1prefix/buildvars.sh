#!/bin/bash
# buildvars.sh NAME... : build bin-NAME for each var/NAME.rs (sequential), restore v0
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
F=/home/claude/projects/varcha-ws/varcha-c1/backends/x86/src/read/compact/index.rs
for v in "$@"; do [ -x $C/bin-$v/varcha-inst-bench ] && continue; cp $C/var/$v.rs $F; $C/bld.sh $v > $C/bld-$v.log 2>&1 || echo "build $v failed"; done
(cd /home/claude/projects/varcha-ws/varcha-c1 && git checkout -q backends/x86/src/read/compact/index.rs)
