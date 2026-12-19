#!/bin/bash
# strace.sh BIN STREAM SKIP N -> per-record instruction counts of the facade `stream` job (latch: the
# `sub %rsi,%rbx; jne` after the black_box lea in varcha_inst_bench::stream_records)
BIN=$1; ST=$2; SKIP=$3; N=$4
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
W=/home/claude/projects/varcha-ws/varcha-c1/target
base=$(nm -C $BIN | grep ' varcha_inst_bench::stream_records$' | cut -d' ' -f1)
rel=$(python3 $C/disasm_fn.py $BIN 'varcha_inst_bench::stream_records' | awk '/lea    0x[0-9a-f]+\(%rsp\),%rax/ {seen=4; next} seen > 0 && /jne/ {print $1; exit} {seen--}')
A=$(printf "0x%x" $((0x555555554000 + 0x$base + 0x$rel)))
G=$(mktemp $C/st-XXXX.gdb)
cat > $G <<G
set pagination off
set confirm off
break *$A
run
continue $SKIP
set \$r = 0
set \$n = 0
while \$r < $N
  stepi
  set \$n = \$n + 1
  if \$pc == $A
    printf "REC n=%d\n", \$n
    set \$r = \$r + 1
    set \$n = 0
  end
  if \$r < $N
    x/i \$pc
  end
end
kill
quit
G
VARCHA_BENCH_JOBS=stream VARCHA_BENCH_STREAMS=$ST timeout 600 gdb -q -batch -x $G --args $BIN $W/inputs 1 1000 $W/inputs-vector $W/inputs-legacy $W/inputs-x87 2>&1 | grep -E "^=>|REC" | sed -E 's/^=> 0x5555555[0-9a-f]+ //'
rm -f $G
