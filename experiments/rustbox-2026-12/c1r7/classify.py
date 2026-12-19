# classify.py BIN WIDTHS : classify long-mode records by head shape
import sys, collections
b = open(sys.argv[1], 'rb').read()
w = open(sys.argv[2], 'rb').read()
at = 0
c = collections.Counter()
ops = collections.Counter()
for n in w:
    ins = b[at:at+n]; at += n
    i = 0
    pre = []
    while ins[i] in (0x66, 0xf2, 0xf3, 0xf0, 0x2e, 0x3e, 0x26, 0x36, 0x64, 0x65, 0x67):
        pre.append(ins[i]); i += 1
    rex = ins[i] & 0xf0 == 0x40
    if rex: i += 1
    op = ins[i]
    if op in (0xc4, 0xc5): kind = 'vex'
    elif op == 0x62: kind = 'evex'
    elif op == 0x0f:
        op2 = ins[i+1]
        kind = '0f' + ('38' if op2 == 0x38 else '3a' if op2 == 0x3a else '')
        ops['0f%02x' % op2] += 1
    else:
        kind = 'one'
        ops['%02x' % op] += 1
    grp = op in (0x80,0x81,0x83,0x8f,0xc0,0xc1,0xc6,0xc7,0xd0,0xd1,0xd2,0xd3,0xf6,0xf7,0xfe,0xff)
    key = ('pre:' + ''.join('%02x' % p for p in pre) if pre else '') + (' rex' if rex else '') + ' ' + kind + (' grp' if grp and kind == 'one' else '')
    c[key.strip()] += 1
tot = sum(c.values())
for k, v in c.most_common(25): print(f"{v/tot*100:6.1f}% {k}")
print('top ops:', ' '.join(f"{k}:{v/tot*100:.1f}" for k, v in ops.most_common(30)))
