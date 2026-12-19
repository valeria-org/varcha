#!/bin/bash
# eolcheck.sh BRANCH: report files whose line-ending style changed between main and BRANCH
B=$1; bad=0
for f in $(git diff --name-only main...$B); do
  git cat-file -e main:$f 2>/dev/null || continue
  a=$(git show main:$f | grep -c $'\r$'); al=$(git show main:$f | wc -l)
  b=$(git show $B:$f | grep -c $'\r$'); bl=$(git show $B:$f | wc -l)
  sa=$([ $a -eq 0 ] && echo LF || ([ $a -ge $((al-1)) ] && echo CRLF || echo MIXED))
  sb=$([ $b -eq 0 ] && echo LF || ([ $b -ge $((bl-1)) ] && echo CRLF || echo MIXED))
  [ "$sa" != "$sb" ] && { echo "CHANGED $f $sa -> $sb"; bad=1; }
done
echo "files: $(git diff --name-only main...$B | wc -l), eol changes: $bad"
