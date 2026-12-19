#!/bin/bash
# verify.sh : correctness checks of the worktree against the base tree, on E-cores.
set -u
W=/home/claude/projects/varcha-ws/varcha-c1
B=$W/target/base
O=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1/verify
mkdir -p $O
export CARGO_INCREMENTAL=0
TS="taskset -c 8-19"
cd $W
step() { echo "=== $1 $(date +%T)"; }
{
step "check"
$TS target/bench-ni/release/check target/xed-inventory/inputs.tsv 2000000
step "format_equal base build"
CARGO_TARGET_DIR=$W/target/c4-base $TS cargo build -q --release --offline --manifest-path $B/benchmarks/c4/Cargo.toml --bin format_equal 2>&1 | tail -3
step "format_equal new build"
CARGO_TARGET_DIR=$W/target/c4-new $TS cargo build -q --release --offline --manifest-path benchmarks/c4/Cargo.toml --bin format_equal 2>&1 | tail -3
rm -rf $O/fe-base $O/fe-new; mkdir -p $O/fe-base $O/fe-new
step "format_equal base run"
$TS $W/target/c4-base/release/format_equal target/inputs target/xed-inventory/inputs.tsv $O/fe-base 2>&1 | tail -5
step "format_equal new run against base"
$TS $W/target/c4-new/release/format_equal target/inputs target/xed-inventory/inputs.tsv $O/fe-new $O/fe-base 2>&1 | tail -8
echo "format_equal rc=$?"
step "effects digest base"
(cd $B && CARGO_TARGET_DIR=$W/target/fx-base $TS cargo run -q --release --offline -p varcha-x86 --all-features --example effects_digest -- dump $O/fx-base.bin $W/target/inputs $W/target/xed-inventory/inputs.tsv 2>&1 | tail -5)
step "effects digest new"
CARGO_TARGET_DIR=$W/target/fx-new $TS cargo run -q --release --offline -p varcha-x86 --all-features --example effects_digest -- dump $O/fx-new.bin target/inputs target/xed-inventory/inputs.tsv 2>&1 | tail -5
step "effects digest compare"
CARGO_TARGET_DIR=$W/target/fx-new $TS cargo run -q --release --offline -p varcha-x86 --all-features --example effects_digest -- compare $O/fx-base.bin $O/fx-new.bin 2>&1 | tail -8
echo "compare rc=$?"
step "done"
} > $O/digests.log 2>&1
