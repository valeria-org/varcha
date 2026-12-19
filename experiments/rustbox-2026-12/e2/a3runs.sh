#!/bin/bash
# a3runs.sh LABEL : effects digest dump, XED effects client and bddisasm MXCSR client on the worktree
cd /home/claude/projects/varcha-ws/varcha-e1
O=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/e2/$1; mkdir -p $O
D=/home/claude/projects/varcha-ws/varcha/target
export CARGO_INCREMENTAL=0
T="taskset -c 8-19"
echo "commit $(git rev-parse --short HEAD) dirty $(git status --porcelain | wc -l)" > $O/summary.txt
s=$(date +%s); $T cargo run --frozen --release -p varcha-x86 --all-features --example effects_digest -- dump $O/effects.bin $D/inputs $D/xed-inventory/inputs.tsv > $O/digest.log 2>&1; echo "digest rc=$? $(( $(date +%s)-s ))s" >> $O/summary.txt
s=$(date +%s); $T cargo run --frozen --release -p varcha-x86 --all-features --example check_xed_effects -- /home/claude/projects/mishegos/src/worker/xed/xed/datafiles $D/xed-inventory > $O/xed.log 2>&1; echo "xed rc=$? $(( $(date +%s)-s ))s" >> $O/summary.txt
s=$(date +%s); $T cargo run --frozen --release -p varcha-x86 --all-features --example check_bddisasm_mxcsr -- /home/claude/projects/mishegos/src/worker/bddisasm/bddisasm/isagenerator/instructions --list > $O/bddisasm.log 2>&1; echo "bddisasm rc=$? $(( $(date +%s)-s ))s" >> $O/summary.txt
echo ALLDONE >> $O/summary.txt
