#!/bin/bash
cd /home/claude/projects/varcha-ws/varcha
L=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/logs
run() { name=$1; shift; start=$(date +%s); "$@" > $L/$name.log 2>&1; rc=$?; echo "$name rc=$rc $(( $(date +%s)-start ))s" >> $L/summary.txt; }
: > $L/summary.txt
run fmt cargo fmt --all --check
run clippy cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" run doc cargo doc --workspace --all-features --no-deps
run test-all cargo test --workspace --all-features
run test-nodef cargo test -p varcha-core -p varcha-layout -p varcha-x86 -p varcha-arm -p varcha --no-default-features
run rust-abi python3 -I -B tools/check_rust_abi.py
echo ALLDONE >> $L/summary.txt
