#!/bin/bash
# build.sh NAME: build counter and harness from the worktree, copy to bin-NAME
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c4s
W=/home/claude/projects/varcha-ws/varcha-c4
N=$1
cd $W && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=target/bench-ni taskset -c 8-19 cargo build --release --offline --manifest-path benchmarks/c4/Cargo.toml --bins 2>&1 | grep -E "^(error|warning: unused)|Finished" 
cd $S/count-new && RUSTUP_TOOLCHAIN=1.100.1 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$S/count-new/target taskset -c 8-19 cargo build --release --offline 2>&1 | grep -E "^error|Finished"
mkdir -p $S/bin-$N && cp $W/target/bench-ni/release/{varcha-c4,relocate_digest,relocate_compare,encode_digest,format_equal,c4-probe} $S/bin-$N/ && cp $S/count-new/target/release/c4count $S/bin-$N/
echo built $N
