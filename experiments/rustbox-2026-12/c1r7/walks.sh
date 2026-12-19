#!/bin/bash
cd /home/claude/projects/varcha-ws/varcha-c1
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=/home/claude/projects/varcha-ws/varcha-c1/target/ws-rel
O=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r7/walks.log
: > $O
for t in "-p varcha-x86 --all-features --test effects_ledger" "-p varcha-x86 --all-features --test form_identity" "-p varcha --all-features --test x86_assembly_ledger"; do
  echo "=== $t $(date +%T)" >> $O
  taskset -c 8-19 cargo test --frozen --release $t -- --ignored 2>&1 | grep -E "^test result|FAILED|panicked|^error" >> $O
  echo "rc=${PIPESTATUS[0]}" >> $O
done
echo "=== nodef $(date +%T)" >> $O
taskset -c 8-19 cargo test --frozen -p varcha-core -p varcha-layout -p varcha-x86 -p varcha-arm -p varcha --no-default-features 2>&1 | grep -E "^test result|FAILED|panicked|^error" | awk '/test result/{p+=$4;f+=$6} /FAILED|panicked|^error/{print} END{print "nodef passed",p,"failed",f}' >> $O
echo WALKSDONE >> $O
