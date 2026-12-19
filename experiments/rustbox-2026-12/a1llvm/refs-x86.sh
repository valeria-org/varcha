#!/bin/bash
# The x86 part of: tools/references.py --llvm --llvm-x86 LLVM --binutils-i386 GAS
# (same environment, filters and example commands; varcha-arm left out, --no-fail-fast added).
W=/home/claude/projects/varcha-ws/varcha-a3
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/a1llvm
B=/home/claude/projects/varcha-ws
cd $W || exit 1
export CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true VARCHA_ICED_FIXTURES=$B/iced/src/UnitTests/Intel
export VARCHA_LLVM_X86=$B/llvm-mc-a8d64261/llvm/test/MC/X86 VARCHA_BINUTILS_I386=/home/claude/projects/refs/gas-i386/i386
T="taskset -c 8-19"
run() { n=$1; shift; s=$(date +%s); "$@" > $S/rx-$n.log 2>&1; echo "$n rc=$? $(( $(date +%s)-s ))s" >> $S/refs-x86-summary.txt; }
: > $S/refs-x86-summary.txt
F="--skip qemu_mte_addresses --skip qemu_simd_conversion --skip qemu_simd_arithmetic --skip qemu_simd_bf16 --skip qemu_simd_controls --skip observed_scalar_dependencies --skip observed_cumulative_flags --skip observed_load_addresses --skip protected_mode_stack_observations --skip llvm_arm_files_ --skip llvm_movprfx --skip llvm_arm23_ --skip llvm_sve_sharing --skip llvm_arm23_scalable_profiles --skip llvm_arm23_a64_profiles --skip independent_preset_streams --skip liblisa_archive"
run ignored $T cargo test --frozen --no-fail-fast -p varcha -p varcha-x86 --features varcha/all,varcha/std -- --ignored $F
run check_info $T cargo run --frozen -p varcha-x86 --all-features --example check_info -- $B/iced/src/UnitTests/Intel/InstructionInfo
run check_format $T cargo run --frozen -p varcha-x86 --all-features --example check_format -- $B/iced/src/UnitTests/Intel/Formatter
for c in check_memory check_stack check_encoder; do
  run $c $T cargo run --frozen -p varcha-x86 --all-features --example $c -- $B/iced/src/UnitTests/Intel/Decoder
done
run check_decoder $T cargo run --frozen -p varcha-x86 --all-features --example check_decoder -- $B/iced/src/UnitTests/Intel/Decoder --x87-effects --evex0f-effects --map38-effects --map3a-effects --fp16-effects --vendor-effects --simd0f-effects --system-effects --state-effects --fixed01-effects --xop-effects --mpx-effects --knc-effects --historical-effects
run check_selection $T cargo run --frozen -p varcha-x86 --all-features --example check_selection -- $B/iced/src/UnitTests/Intel/Decoder $W/target/xed-inventory/witnesses.tsv
echo ALLDONE >> $S/refs-x86-summary.txt
