#!/bin/bash
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c4
V=$S/verify
cd /home/claude/projects/varcha-ws/varcha-c4
export CARGO_INCREMENTAL=0
run() { local name=$1; shift; echo "== $name: $*" ; ( "$@" ) > $V/$name.log 2>&1; echo "rc=$?"; }
T="taskset -c 8-19"
run fmt cargo fmt --all --check
run test-all env CARGO_TARGET_DIR=target/verify $T cargo test --offline --workspace --all-features
run test-nodef env CARGO_TARGET_DIR=target/verify-nd $T cargo test --offline -p varcha-core -p varcha-layout -p varcha-x86 -p varcha-arm -p varcha --no-default-features
run clippy-all env CARGO_TARGET_DIR=target/clippy $T cargo clippy --offline --workspace --all-features --all-targets -- -D warnings
run clippy-nodef env CARGO_TARGET_DIR=target/clippy-nd $T cargo clippy --offline -p varcha-core -p varcha-layout -p varcha-x86 -p varcha-arm -p varcha --no-default-features --all-targets -- -D warnings
run rustdoc env CARGO_TARGET_DIR=target/doc-check RUSTDOCFLAGS="-D warnings" $T cargo doc --offline --workspace --all-features --no-deps
run walk-effects env CARGO_TARGET_DIR=target/verify-rel $T cargo test --offline --release -p varcha-x86 --all-features --test effects_ledger -- --ignored
run walk-forms env CARGO_TARGET_DIR=target/verify-rel $T cargo test --offline --release -p varcha-x86 --all-features --test form_identity -- --ignored
run walk-asm env CARGO_TARGET_DIR=target/verify-rel $T cargo test --offline --release -p varcha --all-features --test x86_assembly_ledger -- --ignored
for f in test-all test-nodef walk-effects walk-forms walk-asm; do
  echo "$f: $(grep -E '^test result' $V/$f.log | awk '{p+=$4; f+=$6; i+=$8} END {print "passed",p,"failed",f,"ignored",i}')"
done
