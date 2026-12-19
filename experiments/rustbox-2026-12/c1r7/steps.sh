#!/bin/bash
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r7
ST=mixed,backend,cpp,holdout,sse,avx,evex,compiler32
JO=iced,yaxpeax,inst-next,summary
$S/pair.sh s35 3 $ST $JO 5 $S/bin/bench-base $S/bin/bench-v4 > $S/pair-s35.txt 2>&1
$S/pair.sh s36 3 $ST $JO 5 $S/bin/bench-v4 $S/bin/bench-v7 > $S/pair-s36.txt 2>&1
$S/pair.sh s37 3 $ST $JO 5 $S/bin/bench-v7 $S/bin/bench-v8 > $S/pair-s37.txt 2>&1
$S/pair.sh s38 3 $ST $JO 5 $S/bin/bench-v8t $S/bin/bench-v12 > $S/pair-s38.txt 2>&1
ALL=mixed,backend,cpp,holdout,sse,avx,evex,address16,arithmetic16,branch16,compiler16,address32,arithmetic32,branch32,compiler32
JALL="inst+name,inst-widths,stream,visit,inst+access,inst+kinds,inst-next,summary-widths,compact-widths,summary,iced,iced+ops,yaxpeax,compact,inst,inst+ops,full"
$S/pair.sh final 3 $ALL "$JALL" 5 $S/bin/bench-base $S/bin/bench-final > $S/pair-final.txt 2>&1
echo STEPSDONE > $S/steps.done
