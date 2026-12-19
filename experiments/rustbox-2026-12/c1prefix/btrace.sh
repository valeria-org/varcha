#!/bin/bash
# btrace.sh BIN STREAM SKIP N -> per-record instruction counts (and trace) of N records of STREAM in the bench binary
BIN=$1; ST=$2; SKIP=$3; N=$4
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
W=/home/claude/projects/varcha-ws/varcha-c1/target
OFF=$($C/bloopoff.sh $BIN)
A=$(printf "0x%x" $((0x555555554000 + OFF)))
G=$(mktemp $C/bt-XXXX.gdb)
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
VARCHA_BENCH_JOBS=inst-next VARCHA_BENCH_STREAMS=$ST timeout 600 gdb -q -batch -x $G --args $BIN $W/inputs 1 1000 $W/inputs-vector $W/inputs-legacy $W/inputs-x87 2>&1 | grep -E "^=>|REC" | sed -E 's/^=> 0x5555555[0-9a-f]+ //'
rm -f $G
