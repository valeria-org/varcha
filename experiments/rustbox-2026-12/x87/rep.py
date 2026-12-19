"""CRLF-preserving exact replacement: rep.py FILE EDITS.py where EDITS.py defines EDITS=[(old,new),...] with LF text."""
import sys
path, edits = sys.argv[1], sys.argv[2]
ns = {}
exec(open(edits).read(), ns)
data = open(path, 'rb').read().decode()
crlf = '\r\n' in data
for old, new in ns['EDITS']:
    if crlf:
        old, new = old.replace('\n', '\r\n'), new.replace('\n', '\r\n')
    n = data.count(old)
    if n != 1:
        sys.exit(f"{path}: {n} matches for {old[:80]!r}")
    data = data.replace(old, new)
open(path, 'wb').write(data.encode())
lines = data.split('\n')
bad = sum(1 for l in lines[:-1] if l.endswith('\r') != crlf)
print(path, 'crlf' if crlf else 'lf', 'mixed lines:', bad)
