#!/bin/bash
# build.sh NAME : build the c5 bins, run the oracle, copy c5 to the scratchpad as c5-NAME
set -e
cd /home/claude/projects/varcha-ws/varcha-c5
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=target/bench-ni taskset -c 8-19 cargo build --release --offline --manifest-path benchmarks/arm/c5/Cargo.toml --bins 2>&1 | grep -E "^(error|warning)" -A8 | head -40
taskset -c 8-19 target/bench-ni/release/oracle /home/claude/projects/varcha-ws/varcha/target/a64-oracle/a64 /home/claude/projects/varcha-ws/varcha/target/a64-oracle/a64/inventory.txt /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c5p/new.bin --against /home/claude/projects/varcha-ws/varcha/target/a64-oracle/base.bin --threads 12 2>&1 | tail -4
cp target/bench-ni/release/c5 /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c5p/c5-$1
