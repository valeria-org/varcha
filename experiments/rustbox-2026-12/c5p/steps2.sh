#!/bin/bash
cd /tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c5p
export VARCHA_C5_JOBS=print,record+print
./pair.sh s7 ./c5-group ./c5-fp2 5 200000 > step-s7.txt
./pair.sh s8 ./c5-fp2 ./c5-svecommit 5 200000 > step-s8.txt
./pair.sh s9 ./c5-svecommit ./c5-extcommit 5 200000 > step-s9.txt
./pair.sh s10 ./c5-extcommit ./c5-brefcommit 5 200000 > step-s10.txt
./pair.sh s11 ./c5-brefcommit ./c5-veccommit 5 200000 > step-s11.txt
./pair.sh s12 ./c5-veccommit ./c5-regcommit 5 200000 > step-s12.txt
./pair.sh s13 ./c5-regcommit ./c5-regwcommit 5 200000 > step-s13.txt
