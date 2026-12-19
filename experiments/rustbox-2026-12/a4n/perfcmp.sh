#!/bin/bash
# perfcmp.sh OUT BIN... : user-mode instructions of each c4 formatting job, 3 repeats per binary.
cd /home/claude/projects/varcha-ws/varcha-a1a4
OUT=$1; shift
: > $OUT
for job in format-intel format-masm format-nasm format-gas format-fast format-intel-inst format-masm-inst format-nasm-inst format-gas-inst format-fast-inst; do
  for rep in 1 2 3; do
    for bin in "$@"; do
      n=$(VARCHA_C4_ONLY=$job taskset -c 7 perf stat -x, -e cpu_core/instructions/u $bin ../varcha/target/inputs 1 200000 2>&1 >/dev/null | grep instructions | cut -d, -f1)
      echo "$job,$(basename $bin),$rep,$n" >> $OUT
    done
  done
done
echo DONE >> $OUT
