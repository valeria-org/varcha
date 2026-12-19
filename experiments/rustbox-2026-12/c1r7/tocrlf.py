# tocrlf.py FILE... : make every line end in CRLF (for files that were CRLF before an edit)
import sys, re
for p in sys.argv[1:]:
    b = open(p, 'rb').read()
    s = re.sub(rb'(?<!\r)\n', b'\r\n', b)
    if s != b:
        open(p, 'wb').write(s)
    print(p, 'lines', s.count(b'\n'), 'crlf', s.count(b'\r\n'))
