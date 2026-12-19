#!/bin/bash
# bloopoff.sh BIN -> absolute offset of the loop check in varcha_inst_bench::inst_next::long
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
base=$(nm -C $1 | grep ' varcha_inst_bench::inst_next::long$' | cut -d' ' -f1)
python3 $C/disasm_fn.py $1 'varcha_inst_bench::inst_next::long' 2>/dev/null | awk -v b=$base '
  /lea    0x[0-9a-f]+\(%rsp\),%rax/ {seen=3; next}
  seen > 0 && /cmp / {print strtonum("0x" b) + strtonum("0x" $1); exit}
  {seen--}'
