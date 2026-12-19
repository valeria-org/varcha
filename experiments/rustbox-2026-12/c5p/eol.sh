#!/bin/bash
# eol.sh [BASE]: for each file changed against BASE (default 6d43f0f) and in the
# working tree, report and fix files whose CRLF status differs from BASE.
cd /home/claude/projects/varcha-ws/varcha-c5
BASE=${1:-6d43f0f}
for f in $(git diff --name-only $BASE; git ls-files --others --exclude-standard); do
  [ -f "$f" ] || continue
  if git cat-file -e $BASE:$f 2>/dev/null; then
    was=$(git show $BASE:$f | grep -c $'\r$')
  else
    was=0
  fi
  now=$(grep -c $'\r$' $f); lines=$(wc -l < $f)
  if [ "$was" -gt 0 ] && [ "$now" -ne "$lines" ]; then
    echo "fix CRLF: $f ($now/$lines)"; python3 -c "import sys;p=sys.argv[1];s=open(p,'rb').read().replace(b'\r\n',b'\n').replace(b'\n',b'\r\n');open(p,'wb').write(s)" $f
  elif [ "$was" -eq 0 ] && [ "$now" -gt 0 ]; then
    echo "fix LF: $f ($now/$lines)"; python3 -c "import sys;p=sys.argv[1];s=open(p,'rb').read().replace(b'\r\n',b'\n');open(p,'wb').write(s)" $f
  fi
done
echo eol-checked
