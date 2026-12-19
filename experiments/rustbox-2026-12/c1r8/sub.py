"""Replace text in a file, keeping its line endings: sub.py FILE OLDFILE NEWFILE [count]."""
import sys
path, oldf, newf = sys.argv[1:4]
count = int(sys.argv[4]) if len(sys.argv) > 4 else 1
s = open(path, newline='').read()
old = open(oldf, newline='').read()
new = open(newf, newline='').read()
crlf = '\r\n' in s
if crlf:
    old = old.replace('\r\n', '\n').replace('\n', '\r\n')
    new = new.replace('\r\n', '\n').replace('\n', '\r\n')
n = s.count(old)
if n != count:
    sys.exit(f"{path}: found {n} occurrences, expected {count}")
s = s.replace(old, new)
open(path, 'w', newline='').write(s)
print(f"{path}: replaced {n} ({'CRLF' if crlf else 'LF'})")
