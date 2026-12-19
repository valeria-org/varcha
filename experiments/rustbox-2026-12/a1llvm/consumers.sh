#!/bin/bash
# A1 LLVM re-run: report consumers and LLVM-tree checkers, on the E-cores.
W=/home/claude/projects/varcha-ws/varcha-a3
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/a1llvm
cd $W || exit 1
export CARGO_INCREMENTAL=0 VARCHA_LIBRARY=$W/target/release/libvarcha.so
PY="taskset -c 8-19 $W/target/venv-a1/bin/python -I -B"
Z=/home/claude/projects/refs/xed/xed-65b44abb914477fa25fbe78f0dcc6abd4d6586f1.zip
REP=$W/target/xed-inventory
LL=/home/claude/projects/varcha-ws/llvm-mc-a8d64261/llvm/test/MC
GAS=/home/claude/projects/refs/gas-i386/i386
run() { n=$1; shift; s=$(date +%s); "$@" > $S/c-$n.log 2>&1; echo "$n rc=$? $(( $(date +%s)-s ))s" >> $S/consumers-summary.txt; }
: > $S/consumers-summary.txt
run vector-cpuid $PY tools/check_vector_cpuid.py $Z $REP
run vector-witnesses $PY tools/check_vector_witnesses.py $REP/witnesses.tsv
run scalar-cpuid $PY tools/check_scalar_cpuid.py $Z $REP
run rex2-cpuid $PY tools/check_rex2_cpuid.py $Z $REP $W/target/xed_inventory
run xed $PY tools/check_xed.py $Z
run apx-census $PY tools/check_apx_census.py $Z
run xed-more $PY tools/check_xed_more.py $Z
run redundant $PY tools/check_redundant_selectors.py $W/target/xed_inventory
run xed-more-llvm $PY tools/check_xed_more.py $Z --llvm $LL/X86 --rows $W/target/xed-more-rows.tsv
run avx-census $PY tools/check_avx_census.py $Z --llvm $LL/X86 --llvm-dis $LL/Disassembler/X86 --binutils $GAS --patterns $W/target/avx-census.tsv
run operands taskset -c 8-19 cargo run --offline --release --manifest-path benchmarks/comparison/Cargo.toml --features operands-check --bin check_xed_operands -- $REP/witnesses.tsv
run families taskset -c 8-19 cargo run --offline --release --manifest-path benchmarks/comparison/Cargo.toml --features generation-check --bin check_families -- $REP
echo ALLDONE >> $S/consumers-summary.txt
