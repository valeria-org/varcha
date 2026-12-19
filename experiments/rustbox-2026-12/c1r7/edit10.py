p = 'backends/x86/src/read/compact/index.rs'
s = open(p, 'rb').read().decode().replace('\r\n', '\n')
def rep(old, new):
    global s
    assert s.count(old) == 1, old[:60]
    s = s.replace(old, new)
rep('''    end += if top.layout.is_none_or(|l| l.modrm()) {
        len
    } else {
        0
    };''', '''    end += core::hint::select_unpredictable(top.layout.is_none_or(|l| l.modrm()), len, 0);''')
open(p, 'wb').write(s.replace('\n', '\r\n').encode())
print('ok')
