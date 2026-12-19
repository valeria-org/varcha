#!/bin/bash
# Three rotations of the rustbox baselines on P-core 3: inst, c4, c5, C batch.
# Each suite's own rounds rotate and alternate the engines.
cd /home/claude/projects/varcha-ws/varcha || exit 1
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/bench
B=target/bench-ni/release
CORE=${CORE:-3}
export MAXLOAD=${MAXLOAD:-30}
for r in 1 2 3; do
    $S/run.sh inst-$r $CORE -- $B/varcha-inst-bench target/inputs 5 300000 target/inputs-vector target/inputs-legacy
    $S/run.sh c4-$r $CORE -- $B/varcha-c4 target/inputs 5 200000
    $S/run.sh c5-$r $CORE -- $B/c5 target/a64-oracle/a64 7 300000
    for s in mixed backend cpp holdout; do
        $S/run.sh cbench-$s-$r $CORE -- $B/c_bench target/inputs/$s.bin 7 300000
    done
done
echo rotation-done
