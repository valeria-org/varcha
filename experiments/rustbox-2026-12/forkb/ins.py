# Usage: python3 ins.py FILE SPEC.py
# SPEC.py defines DOCS = {orig_line_number: "doc text, may contain \n for new doc lines"}
import sys, re
path, spec = sys.argv[1], sys.argv[2]
ns = {}
exec(open(spec).read(), ns)
docs = ns['DOCS']
b = open(path, 'rb').read()
crlf = b.count(b'\r\n')
lf = b.count(b'\n')
nl = '\r\n' if crlf == lf and crlf > 0 else '\n'
assert crlf in (0, lf), f"mixed endings in {path}"
text = b.decode('utf-8')
lines = text.split(nl)
for ln in sorted(docs, reverse=True):
    idx = ln - 1
    target = lines[idx]
    indent = re.match(r'\s*', target).group(0)
    # move above attributes at the same indentation
    j = idx
    while j > 0 and lines[j-1].startswith(indent + '#[') and not lines[j-1].startswith(indent + '#[doc'):
        j -= 1
    if j > 0 and lines[j-1].strip().startswith('///'):
        print(f"warning: {path}:{ln} already preceded by doc", file=sys.stderr)
    new = [indent + ('/// ' + t if t else '///') for t in docs[ln].split('\n')]
    lines[j:j] = new
out = nl.join(lines)
open(path, 'wb').write(out.encode('utf-8'))
