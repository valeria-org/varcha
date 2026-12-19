#!/bin/bash
# bldd.sh NAME : build bench and shapes from the scratch dev tree, copy to bin/
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r10
cd $S/tree-dev || exit 1
CARGO_INCREMENTAL=0 taskset -c 8-19 cargo build --offline --release --manifest-path benchmarks/inst/Cargo.toml --bin varcha-inst-bench --bin shapes > $S/buildd.log 2>&1 || { grep -E '^(error|warning)' -A8 $S/buildd.log | head -40; exit 1; }
cp benchmarks/inst/target/release/shapes $S/bin/shapes-$1 && cp benchmarks/inst/target/release/varcha-inst-bench $S/bin/bench-$1
