#!/bin/bash
# Compare CRLF line counts of changed files against HEAD.
cd /home/claude/projects/varcha-ws/varcha-e1
git diff --name-only HEAD | while read f; do
  [ -f "$f" ] || continue
  a=$(git show HEAD:"$f" 2>/dev/null | grep -c $'\r$'); at=$(git show HEAD:"$f" 2>/dev/null | grep -c "")
  b=$(grep -c $'\r$' "$f"); bt=$(grep -c "" "$f")
  if [ "$a" -eq 0 ] && [ "$b" -ne 0 ]; then echo "CRLF ADDED $f $b"; fi
  if [ "$a" -ne 0 ] && [ "$a" -eq "$at" ] && [ "$b" -ne "$bt" ]; then echo "CRLF LOST $f $b/$bt (was $a/$at)"; fi
  if [ "$a" -ne 0 ] && [ "$a" -ne "$at" ]; then echo "MIXED $f now $b/$bt was $a/$at"; fi
done
echo eol-check-done
