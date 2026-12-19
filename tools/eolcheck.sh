#!/bin/bash
# The repository mixes CRLF and LF files (README.md is CRLF, STATUS.md LF, for
# example). Report every file whose line-ending style differs between BASE and
# BRANCH, among the files the branch changed. Run it before merging a branch.
#
# Usage: bash tools/eolcheck.sh BRANCH [BASE]   (BASE defaults to main)
# Exit status 1 if a file's style changed.
set -u
B=${1:?usage: eolcheck.sh BRANCH [BASE]}
A=${2:-main}
cd "$(dirname "$0")/.." || exit 1
bad=0
style() {
    local cr lines
    cr=$(git show "$1:$2" | grep -c $'\r$')
    lines=$(git show "$1:$2" | wc -l)
    if [ "$cr" -eq 0 ]; then echo LF; elif [ "$cr" -ge $((lines - 1)) ]; then echo CRLF; else echo MIXED; fi
}
files=$(git diff --name-only "$A...$B")
for f in $files; do
    git cat-file -e "$A:$f" 2>/dev/null || continue
    git cat-file -e "$B:$f" 2>/dev/null || continue
    sa=$(style "$A" "$f")
    sb=$(style "$B" "$f")
    [ "$sa" != "$sb" ] && { echo "CHANGED $f $sa -> $sb"; bad=1; }
done
echo "files: $(echo "$files" | grep -c .), eol changes: $bad"
exit $bad
