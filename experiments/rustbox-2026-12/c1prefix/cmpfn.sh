#!/bin/bash
# cmpfn.sh A_BIN B_BIN : for each benchmark loop, whether the normalized code is identical
C=/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1prefix
for f in 'varcha_inst_bench::inst_next::long' 'varcha_inst_bench::inst_next::protected' 'varcha_inst_bench::inst_next::real' 'varcha_inst_bench::summary::long' 'varcha_inst_bench::summary::protected' 'varcha_inst_bench::summary::real' 'varcha_inst_bench::lengths::long' 'varcha_inst_bench::lengths::protected' 'varcha_inst_bench::lengths::real' 'varcha_inst_bench::stream_records' 'varcha_inst_bench::visit' '<varcha_x86::read::compact::CompactDecoder>::other_inst' '<varcha_x86::read::compact::CompactDecoder>::other_inst_rest' '<varcha_x86::read::compact::LongHeads as varcha_x86::read::compact::index::lengths::Heads>::len_alone' '<varcha_x86::read::compact::LegacyHeads as varcha_x86::read::compact::index::lengths::Heads>::len_alone'; do
  a=$(python3 $C/disasm_fn.py $1 "$f" 2>/dev/null | cut -c8- | sed -E 's/<[^>]*>//g' | md5sum | cut -c1-8)
  b=$(python3 $C/disasm_fn.py $2 "$f" 2>/dev/null | cut -c8- | sed -E 's/<[^>]*>//g' | md5sum | cut -c1-8)
  na=$(python3 $C/disasm_fn.py $1 "$f" 2>/dev/null | wc -l); nb=$(python3 $C/disasm_fn.py $2 "$f" 2>/dev/null | wc -l)
  if [ "$a" = "$b" ]; then s=same; else s=DIFF; fi
  echo "$s $na $nb $f"
done
