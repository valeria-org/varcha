#!/bin/bash
# Type-check standalone harness files: standalone.sh REV_OF_SOURCES(worktree|base)
# Builds rmeta for core/x86/arm from the worktree ("current") and from ce4c498 ("archived"),
# then emits metadata for the standalone files changed by E1.
set -u
W=/home/claude/projects/varcha-ws/varcha-e1
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/e1/sa
SRC=${1:-worktree}
OUT=$S/out-$SRC; mkdir -p $OUT; rm -f $OUT/*
BASE=$S/base
if [ ! -d $BASE ]; then mkdir -p $BASE && (cd $W && git archive ce4c498 crates/core backends/x86 backends/arm benchmarks tools) | tar -x -C $BASE; fi
if [ $SRC = worktree ]; then T=$W; else T=$BASE; fi
R="rustc --edition=2024 --emit=metadata -C opt-level=0 --out-dir $OUT"
F() { for f in "$@"; do printf -- '--cfg\nfeature="%s"\n' $f; done; }
X86F=$(F format info encode asm relocate | tr '\n' ' ')
build() { # name tree
  $R --crate-type=rlib --crate-name $1_core $2/crates/core/src/lib.rs --cfg 'feature="format"' || return 1
  $R --crate-type=rlib --crate-name $1_x86 $2/backends/x86/src/lib.rs --cfg 'feature="format"' --cfg 'feature="info"' --cfg 'feature="encode"' --cfg 'feature="asm"' --cfg 'feature="relocate"' --extern varcha_core=$OUT/lib$1_core.rmeta || return 1
  $R --crate-type=rlib --crate-name $1_arm $2/backends/arm/src/lib.rs --cfg 'feature="format"' --cfg 'feature="encode"' --cfg 'feature="asm"' --extern varcha_core=$OUT/lib$1_core.rmeta || return 1
}
build archived $BASE && echo "archived built"
build current $T && echo "current built"
L="-L $OUT"
chk() { name=$(echo "$1" | tr -c "a-zA-Z0-9_\n" "_"); shift; if $R --crate-type=bin "$@" $L > $OUT/$name.log 2>&1; then echo "$name ok"; else echo "$name FAIL ($(grep -c '^error' $OUT/$name.log) errors)"; fi; }
# compare_revision: archived = ce4c498, current = $T
for cfgset in "" "compare_compact" "compare_compact compare_operands_into compare_avx10 packed_selectors vector_matrix wide_matrix"; do
  c=$(for x in $cfgset; do printf -- '--cfg %s ' $x; done)
  chk "compare_revision[$cfgset]" $T/benchmarks/comparison/compare_revision.rs $c --extern archived_core=$OUT/libarchived_core.rmeta --extern archived_x86=$OUT/libarchived_x86.rmeta --extern current_core=$OUT/libcurrent_core.rmeta --extern current_x86=$OUT/libcurrent_x86.rmeta
done
chk check_ymm_revision $T/tools/check_ymm_revision.rs --extern varcha_core=$OUT/libcurrent_core.rmeta --extern varcha_x86=$OUT/libcurrent_x86.rmeta
chk x86_legacy_audit $T/benchmarks/x86-legacy/audit.rs --extern varcha_core=$OUT/libcurrent_core.rmeta --extern current=$OUT/libcurrent_x86.rmeta --extern prior=$OUT/libcurrent_x86.rmeta
chk arm_compare $T/benchmarks/arm/compare.rs --extern varcha_core=$OUT/libcurrent_core.rmeta --extern current=$OUT/libcurrent_arm.rmeta --extern archived=$OUT/libcurrent_arm.rmeta
