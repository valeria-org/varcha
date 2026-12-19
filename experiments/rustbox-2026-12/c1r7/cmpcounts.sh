#!/bin/bash
# cmpcounts.sh BIN_A BIN_B [JOBS]: instructions per record of all 15 streams for both binaries, side by side
S=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r7
J=${3:-inst-next summary}
PASSES=${PASSES:-20} $S/counts.sh $1 12 "$J" > $S/cmp-a.txt &
PASSES=${PASSES:-20} $S/counts.sh $2 14 "$J" > $S/cmp-b.txt &
wait
paste $S/cmp-a.txt $S/cmp-b.txt | awk '{printf "%-13s %-9s %8.2f %8.2f %+7.2f   miss %.3f %.3f\n", $1, $2, $4, $13, $13-$4, $8, $17}'
