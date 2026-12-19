# Usage: python3 crlfedit.py FILE SPEC.py ; SPEC defines REP = [(old, new), ...] in LF form.
import sys
path, spec = sys.argv[1], sys.argv[2]
ns = {}
exec(open(spec).read(), ns)
b = open(path, 'rb').read().decode()
crlf = '\r\n' in b
if crlf:
    assert b.count('\r\n') == b.count('\n'), 'mixed endings before edit'
s = b.replace('\r\n', '\n')
assert '\r' not in s
for old, new in ns['REP']:
    n = s.count(old)
    if n != 1:
        sys.exit(f'{n} matches for: {old[:80]!r}')
    s = s.replace(old, new)
if crlf:
    s = s.replace('\n', '\r\n')
open(path, 'wb').write(s.encode())
print('ok', path, 'crlf' if crlf else 'lf')
