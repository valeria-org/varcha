import sys, collections
for path in sys.argv[1:]:
    b = open(path + '.bin', 'rb').read(); w = open(path + '.widths', 'rb').read()
    at = 0; c = collections.Counter(); n = 0
    for k in w:
        ins = b[at:at+k]; at += k; n += 1
        i = 0
        while ins[i] in (0x66, 0xf2, 0xf3, 0xf0, 0x2e, 0x3e, 0x26, 0x36, 0x64, 0x65, 0x67): i += 1
        if ins[i] & 0xf0 == 0x40: i += 1
        if ins[i] in (0xf6, 0xf7):
            g = (ins[i+1] >> 3) & 7
            c['test' if g < 2 else 'other'] += 1
        elif ins[i] in (0xa8, 0xa9): c['acc-test'] += 1
    print(path.split('/')[-1], n, {k: f"{v/n*100:.2f}%" for k, v in c.items()})
