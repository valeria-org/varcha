p = 'backends/x86/src/read/compact/index.rs'
s = open(p, 'rb').read().decode().replace('\r\n', '\n')
def rep(old, new):
    global s
    assert s.count(old) == 1, old[:60]
    s = s.replace(old, new)
rep('''    let full = (if modrm { address } else { 0 } + tail) + (next + usize::from(test));
''', '''    let full = (if modrm { address } else { 0 } + tail) + (next + usize::from(test));
    // No plain head is longer than 15 bytes. Tested first, so that the
    // length is computed before the other tests rather than after them.
    if full > 15 {
        return None;
    }
''')
open(p, 'wb').write(s.replace('\n', '\r\n').encode())
print('ok')
