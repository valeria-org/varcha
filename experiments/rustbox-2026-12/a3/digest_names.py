import sys, subprocess, collections
differs, inputs, ledger = sys.argv[1:4]
rows = [l.split('\t')[0] for l in open(inputs).read().splitlines()[1:]]
names = {}
for l in open(ledger).read().splitlines()[1:]:
    f = l.split('|')
    names[(int(f[0]), int(f[1], 16))] = f[3]
count = collections.Counter()
xed = collections.defaultdict(set)
for l in open(differs):
    _, src, _, mode, _, prof, _, pos = l.split()
    mode, pos = int(mode), int(pos, 16)
    if src.startswith('forms'):
        count[(names.get((mode, pos), '?form'))] += 1
    elif src == 'xed':
        xed[mode].add(pos)
        count[('xed', mode, pos)] += 1
    else:
        count[(src,)] += 1
triples = {16: 'i386-unknown-linux-code16', 32: 'i386', 64: 'x86_64'}
mn = {}
for mode, poss in xed.items():
    for p in sorted(poss):
        text = ' '.join('0x' + rows[p][i:i+2] for i in range(0, len(rows[p]), 2))
        out = subprocess.run(['llvm-mc-21', '--disassemble', '-triple=' + triples[mode], '-x86-asm-syntax=intel', '-output-asm-variant=1'], input=text, capture_output=True, text=True)
        lines = [x.strip() for x in out.stdout.splitlines() if x.strip() and not x.strip().startswith('.')]
        mn[(mode, p)] = (lines[0].split()[0] if lines else '?' + rows[p])
by = collections.Counter()
for k, n in count.items():
    if k[0] == 'xed':
        by['xed ' + mn.get((k[1], k[2]), '?')] += n
    else:
        by[k if isinstance(k, str) else k[0]] += n
for k, n in sorted(by.items(), key=lambda x: -x[1]):
    print(n, k)
print(sum(by.values()))
