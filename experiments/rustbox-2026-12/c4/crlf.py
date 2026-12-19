import sys
for p in sys.argv[1:]:
    b = open(p, 'rb').read()
    n = b.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
    if n != b:
        open(p, 'wb').write(n)
        print('fixed', p)
