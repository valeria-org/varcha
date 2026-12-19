#!/bin/bash
# btrace.sh BIN LOOPCMP_OFFSET STREAM SKIP N -> instruction trace of N records of STREAM in the bench binary after SKIP loop iterations
BIN=$1; OFF=$2; ST=$3; SKIP=$4; N=$5
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r10
I=/home/claude/projects/varcha-ws/varcha/target
A=$(printf "0x%x" $((0x555555554000 + OFF)))
G=$S/bt-$$.gdb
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
VARCHA_BENCH_JOBS=inst-next VARCHA_BENCH_STREAMS=$ST timeout 300 gdb -q -batch -x $G --args $BIN $I/inputs 1 1000 $I/inputs-vector $I/inputs-legacy 2>&1 | grep -E "^=>|REC" | sed -E 's/<[^>]*>//; s/^=> 0x5555555/ /'
rm -f $G
