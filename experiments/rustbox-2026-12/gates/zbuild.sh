#!/bin/bash
# Build and gate Zydis C6 stages and C4 rows from current main (no timing).
set -u
W=/home/claude/projects/varcha-ws/varcha-zydis
V=/home/claude/projects/varcha-ws/varcha
Z=/home/claude/projects/mishegos/src/worker/zydis/zydis
export CARGO_INCREMENTAL=0
cd $W
TREES="--zydis-tree $Z --zycore-tree $Z/dependencies/zycore"
taskset -c 8-19 python3 -I -B benchmarks/zydis/run.py $TREES --amd64 $V/target/inputs --amd64 $V/target/inputs-vector \
    --legacy-tests ../iced/src/UnitTests/Intel/Decoder --out target/zydis-main-c6 || exit 1
echo c6-gated
taskset -c 8-19 python3 -I -B benchmarks/zydis/run.py $TREES --c4 --amd64 $V/target/inputs --out target/zydis-main-c4 || exit 1
echo c4-gated
