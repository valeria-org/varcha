#!/bin/bash
# Optional x86 checkers that compare effects, usage or flags (and their neighbours), on the E-cores.
W=/home/claude/projects/varcha-ws/varcha-a3
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/a3checkers
I=/home/claude/projects/varcha-ws/iced/src/UnitTests/Intel
cd $W || exit 1
export CARGO_INCREMENTAL=0 VARCHA_LIBRARY=$W/target/release/libvarcha.so
T="taskset -c 8-19"
PY="$T $W/target/venv-a1/bin/python -I -B"
CMP="cargo run --frozen --release --manifest-path benchmarks/comparison/Cargo.toml"
run() { n=$1; shift; s=$(date +%s); "$@" > $S/sw-$n.log 2>&1; echo "$n rc=$? $(( $(date +%s)-s ))s" >> $S/sweep-summary.txt; }
: > $S/sweep-summary.txt
run cbuild $T cargo build --frozen --release -p varcha-c
run check_effects $T $CMP --features effects-check --bin check_effects
for b in check_amx check_simd0f check_system check_xop; do run $b $T $CMP --features xop-check --bin $b; done
run knc_check $T $CMP --features knc-check --bin knc_check
for b in check_map38 check_map3a check_fp16 check_evex0f check_prefixes; do run $b $T $CMP --features map38-check --bin $b; done
run check_truncation $T $CMP --features truncation-check --bin check_truncation
run check_relax $T $CMP --features relax-check --bin check_relax -- $I/Decoder
run check_opinfo $T $CMP --features opinfo-check --bin check_opinfo -- $I/Decoder
run check_codeasm $T $CMP --features codeasm-check --bin check_codeasm -- /home/claude/projects/varcha-ws/iced/src/rust/iced-x86/src/code_asm
run check_generations $T $CMP --features generation-check --bin check_generations
run check_llvm_x86 $T $CMP --features llvm-check --bin check_llvm_x86 -- /home/claude/projects/varcha-ws/varcha/target/llvm/inventory.tsv
run check_xed_effects $T cargo run --frozen --release -p varcha-x86 --all-features --example check_xed_effects -- $W/target/xed-src/xed/datafiles $W/target/xed-inventory
run check_bddisasm_mxcsr $T cargo run --frozen --release -p varcha-x86 --all-features --example check_bddisasm_mxcsr -- /home/claude/projects/mishegos/src/worker/bddisasm/bddisasm/isagenerator/instructions
run masked_memory $PY backends/x86/tests/check_masked_memory.py $I/InstructionInfo $W/target/xed-inventory/witnesses.tsv $I/Decoder
run far_usage $PY backends/x86/tests/check_far_usage.py $I/Decoder
run x87_condition $PY backends/x86/tests/check_x87_condition.py $W/target/xed-src/xed/datafiles/xed-isa.txt
run xstate_rex2 $PY backends/x86/tests/check_xstate_rex2.py --oracle $W/target/xed_inventory
run x86_addresses $PY tools/check_x86_addresses.py /home/claude/projects/varcha-ws/iced/src/UnitTests/Intel/Instruction/VirtualAddressTests.txt
run x86_blocks $PY tools/check_x86_blocks.py /home/claude/projects/varcha-ws/iced/src/rust/iced-x86/src/block_enc/tests
echo ALLDONE >> $S/sweep-summary.txt
