#!/bin/bash
# quick.sh BIN... : median user instructions of format-intel-inst, format-gas-inst and format-nasm-inst (3 runs) per binary
cd /home/claude/projects/varcha-ws/varcha-a1a4
for job in format-intel-inst format-gas-inst format-nasm-inst; do
  for bin in "$@"; do
    v=$(for r in 1 2 3; do VARCHA_C4_ONLY=$job taskset -c 7 perf stat -x, -e cpu_core/instructions/u $bin ../varcha/target/inputs 1 200000 2>&1 >/dev/null | grep instructions | cut -d, -f1; done | sort -n | sed -n 2p)
    echo "$job $(basename $bin) $v"
  done
done
