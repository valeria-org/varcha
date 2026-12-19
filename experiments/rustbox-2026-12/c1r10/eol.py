"""eol.py [lf FILE...] | fix : convert files to LF for editing, or restore every modified file's baseline ending."""
import subprocess, sys
S = '/tmp/claude-1000/-home-claude-projects/bac70b2b-444b-4827-9440-9941275fbbe9/scratchpad/c1r10/'
ROOT = '/home/claude/projects/varcha-ws/varcha-c1/'
crlf = {l.split()[0] for l in open(S + 'crlf-files.txt')}
if sys.argv[1] == 'lf':
    for f in sys.argv[2:]:
        p = ROOT + f
        b = open(p, 'rb').read()
        open(p, 'wb').write(b.replace(b'\r\n', b'\n'))
else:
    out = subprocess.run(['git', 'status', '--porcelain'], cwd=ROOT, capture_output=True, text=True).stdout
    for line in out.splitlines():
        f = line[3:]
        if not f.endswith(('.rs', '.md', '.toml', '.py', '.c', '.h', '.psv', '.txt')):
            continue
        p = ROOT + f
        try:
            b = open(p, 'rb').read()
        except (FileNotFoundError, IsADirectoryError):
            continue
        lf = b.replace(b'\r\n', b'\n')
        want = lf.replace(b'\n', b'\r\n') if f in crlf else lf
        if want != b:
            open(p, 'wb').write(want)
            print('fixed', f, 'crlf' if f in crlf else 'lf')
        else:
            print('ok', f, 'crlf' if f in crlf else 'lf')
