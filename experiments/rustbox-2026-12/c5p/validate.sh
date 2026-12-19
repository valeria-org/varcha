#!/bin/bash
cd /home/claude/projects/varcha-ws/varcha-c5
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=target/validate
set -o pipefail
echo "== fmt"; cargo fmt --all --check && echo fmt-ok
echo "== test all-features"; taskset -c 8-19 cargo test --offline --workspace --all-features 2>&1 | grep -E "^test result" | awk '{p+=$4; f+=$6; i+=$8} END {print "passed",p,"failed",f,"ignored",i}'
echo "== test no-default"; taskset -c 8-19 cargo test --offline -p varcha-core -p varcha-layout -p varcha-x86 -p varcha-arm -p varcha --no-default-features 2>&1 | grep -E "^test result" | awk '{p+=$4; f+=$6; i+=$8} END {print "passed",p,"failed",f,"ignored",i}'
echo "== clippy"; taskset -c 8-19 cargo clippy --offline --workspace --all-targets --all-features -- -D warnings 2>&1 | grep -E "^(error|warning)" | head -5; echo clippy-done
echo "== doc"; RUSTDOCFLAGS="-D warnings" taskset -c 8-19 cargo doc --offline --workspace --all-features --no-deps 2>&1 | grep -E "^(error|warning)" | head -5; echo doc-done
