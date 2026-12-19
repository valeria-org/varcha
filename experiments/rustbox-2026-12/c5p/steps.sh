#!/bin/bash
cd /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c5p
B=/home/claude/projects/varcha-ws/varcha-c5/target/bench-base/release/c5
export VARCHA_C5_JOBS=print,record+print
./pair.sh s1 $B ./c5-text 5 200000 > step-s1.txt
./pair.sh s2 ./c5-text ./c5-digits 5 200000 > step-s2.txt
./pair.sh s3 ./c5-digits ./c5-inst 5 200000 > step-s3.txt
./pair.sh s4 ./c5-inst ./c5-layout 5 200000 > step-s4.txt
./pair.sh s5 ./c5-layout ./c5-svew2 5 200000 > step-s5.txt
