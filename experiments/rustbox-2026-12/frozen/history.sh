#!/bin/bash
# Footprint (code size and stack) at earlier merge points, from git archive exports under target/.
export CARGO_INCREMENTAL=0
for c in "$@"; do
  d=/home/claude/projects/varcha-ws/varcha-a3/target/fp-history/$c
  rm -rf $d; mkdir -p $d && git -C /home/claude/projects/varcha-ws/varcha-a3 archive $c | tar -x -C $d || exit 1
  s=$(date +%s)
  (cd $d && taskset -c 8-19 python3 tools/footprint.py > /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/frozen/hist-$c-size.md 2> /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/frozen/hist-$c-size.err; echo rc=$? >> /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/frozen/hist-$c-size.err)
  (cd $d && CARGO_TARGET_DIR=$d/target/footprint taskset -c 8-19 cargo run --release --offline --manifest-path benchmarks/footprint/Cargo.toml --features stack --bin varcha-footprint -- /home/claude/projects/varcha-ws/varcha/target/inputs > /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/frozen/hist-$c-stack.md 2> /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/frozen/hist-$c-stack.err; echo rc=$? >> /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/frozen/hist-$c-stack.err)
  echo "$c $(( $(date +%s)-s ))s" >> /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/frozen/hist-summary.txt
  rm -rf $d
done
echo ALLDONE >> /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/frozen/hist-summary.txt
