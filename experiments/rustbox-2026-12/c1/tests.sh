#!/bin/bash
# tests.sh : workspace checks on E-cores
set -u
W=/home/claude/projects/varcha-ws/varcha-c1
O=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1/verify
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$W/target/ws RUSTDOCFLAGS="-D warnings"
cd $W
TS="taskset -c 8-19"
run() { echo "=== $* $(date +%T)"; $TS "$@" 2>&1 | grep -E "^test result|FAILED|panicked|^error|^warning|failed|Finished|could not" | grep -v "^test result: ok. 0 passed" ; echo "rc=${PIPESTATUS[0]}"; }
{
run cargo fmt --all --check
run cargo doc --frozen --workspace --all-features --no-deps
run cargo clippy --frozen --workspace --all-targets --all-features -- -D warnings
run cargo test --frozen --workspace --all-features
run cargo test --frozen -p varcha-core -p varcha-layout -p varcha-x86 -p varcha-arm -p varcha --no-default-features
run cargo test --frozen --release -p varcha-x86 --all-features --test effects_ledger -- --ignored
run cargo test --frozen --release -p varcha-x86 --all-features --test form_identity -- --ignored
run cargo test --frozen --release -p varcha --all-features --test x86_assembly_ledger -- --ignored
echo "=== done $(date +%T)"
} > $O/tests.log 2>&1
