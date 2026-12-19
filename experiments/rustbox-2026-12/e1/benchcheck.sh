#!/bin/bash
# Check external workspaces: benchcheck.sh LABEL ws...   (ws: c4 comparison footprint inst stages arm/c5 fuzz freestanding)
cd /home/claude/projects/varcha-ws/varcha-e1
L=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/e1/logs-$1; shift
mkdir -p $L
export CARGO_INCREMENTAL=0
for w in "$@"; do
  case $w in
    fuzz) m=fuzz/Cargo.toml; fl="--frozen";;
    freestanding) m=consumers/freestanding/Cargo.toml; fl="--offline";;
    *) m=benchmarks/$w/Cargo.toml; fl="--offline";;
  esac
  n=${w//\//-}
  s=$(date +%s)
  taskset -c 8-19 cargo check $fl --manifest-path $m --all-targets --all-features --message-format short > $L/$n-check.log 2>&1; rc1=$?
  taskset -c 8-19 cargo build --release $fl --manifest-path $m > $L/$n-build.log 2>&1; rc2=$?
  echo "$w check=$rc1 build=$rc2 $(( $(date +%s)-s ))s"
done
