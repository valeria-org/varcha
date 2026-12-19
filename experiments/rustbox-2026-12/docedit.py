# Usage: python3 docedit.py FILE < pairs.py   (pairs.py defines reps = [(old, new), ...] with \n endings)
import sys
path = sys.argv[1]
ns = {}
exec(sys.stdin.read(), ns)
reps = ns['reps']
b = open(path, 'rb').read()
crlf = b.count(b'\r\n')
lf = b.count(b'\n')
is_crlf = crlf == lf and lf > 0
if not is_crlf:
    assert crlf == 0, f"mixed endings in {path}: {crlf}/{lf}"
s = b.decode('utf-8')
if is_crlf:
    s = s.replace('\r\n', '\n')
for a, n in reps:
    c = s.count(a)
    assert c == 1, f"{c} matches for: {a[:80]!r}"
    s = s.replace(a, n)
if is_crlf:
    s = s.replace('\n', '\r\n')
open(path, 'wb').write(s.encode('utf-8'))
print(path, 'CRLF' if is_crlf else 'LF', 'ok')
