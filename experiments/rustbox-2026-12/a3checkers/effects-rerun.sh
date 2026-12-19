#!/bin/bash
W=/home/claude/projects/varcha-ws/varcha-a3
T=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/a3checkers
I=/home/claude/projects/varcha-ws/iced/src/UnitTests/Intel
cd $W || exit 1
export CARGO_INCREMENTAL=0 VARCHA_LIBRARY=$W/target/release/libvarcha.so
X="taskset -c 8-19"
PY="$X $W/target/venv-a1/bin/python -I -B"
CMP="cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml"
run() { n=$1; shift; s=$(date +%s); "$@" > $T/re-$n.log 2>&1; echo "$n rc=$? $(( $(date +%s)-s ))s" >> $T/rerun-summary.txt; }
: > $T/rerun-summary.txt
run cbuild $X cargo build --frozen --release -p varcha-c
run check_info $X cargo run --frozen -p varcha-x86 --all-features --example check_info -- $I/InstructionInfo
run check_decoder $X cargo run --frozen -p varcha-x86 --all-features --example check_decoder -- $I/Decoder --x87-effects --evex0f-effects --map38-effects --map3a-effects --fp16-effects --vendor-effects --simd0f-effects --system-effects --state-effects --fixed01-effects --xop-effects --mpx-effects --knc-effects --historical-effects
run check_xed_effects $X cargo run --frozen --release -p varcha-x86 --all-features --example check_xed_effects -- $W/target/xed-src/xed/datafiles $W/target/xed-inventory
run check_bddisasm_mxcsr $X cargo run --frozen --release -p varcha-x86 --all-features --example check_bddisasm_mxcsr -- /home/claude/projects/mishegos/src/worker/bddisasm/bddisasm/isagenerator/instructions
run check_effects $X $CMP --features effects-check --bin check_effects
run check_system $X $CMP --features xop-check --bin check_system
run check_simd0f $X $CMP --features xop-check --bin check_simd0f
run check_amx $X $CMP --features xop-check --bin check_amx
run masked_memory $PY backends/x86/tests/check_masked_memory.py $I/InstructionInfo $W/target/xed-inventory/witnesses.tsv $I/Decoder
run far_usage $PY backends/x86/tests/check_far_usage.py $I/Decoder
echo ALLDONE >> $T/rerun-summary.txt
