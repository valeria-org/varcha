#!/bin/bash
# shapecount.sh BIN JOB HEX... -> instructions per record of each repeated shape
BIN=$1; JOB=$2; shift 2
for h in "$@"; do
  a=$(SHAPES_COUNT=$JOB:100 perf stat -x, -e cpu_core/instructions/u taskset -c 3 $BIN 64 $h 2>&1 >/dev/null | grep instructions | cut -d, -f1)
  b=$(SHAPES_COUNT=$JOB:1100 perf stat -x, -e cpu_core/instructions/u taskset -c 3 $BIN 64 $h 2>&1 >/dev/null | grep instructions | cut -d, -f1)
  python3 -c "print('$h', round(($b-$a)/1000/1000,1))"
done
