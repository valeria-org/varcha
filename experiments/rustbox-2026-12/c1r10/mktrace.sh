#!/bin/bash
# mktrace.sh BIN LOOPTOP_OFFSET MODE HEX -> one record's instruction trace (PIE base 0x555555554000)
BIN=$1; OFF=$2; MODE=$3; HEX=$4
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r10
A=$(printf "0x%x" $((0x555555554000 + OFF)))
G=$S/t-$$.gdb
cat > $G <<G
set pagination off
set confirm off
break *$A
run
continue 5
set \$n = 0
while \$n < 600
  stepi
  set \$n = \$n + 1
  if \$pc == $A
    printf "N=%d\n", \$n
    set \$n = 1000
  end
  if \$n < 1000
    x/i \$pc
  end
end
kill
quit
G
SHAPES_COUNT=inst-next:3 timeout 120 gdb -q -batch -x $G --args $BIN $MODE $HEX 2>&1 | grep -E "^=>|N=" | sed -E 's/<[^>]*>//; s/^=> 0x5555555/ /'
rm -f $G
