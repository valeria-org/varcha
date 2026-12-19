p = 'backends/x86/src/read/compact/index.rs'
s = open(p, 'rb').read().decode().replace('\r\n', '\n')
def rep(old, new):
    global s
    assert s.count(old) == 1, old[:60]
    s = s.replace(old, new)
rep('''    let os = usize::from(OS);
    let b = [w[os], w[os + 1], w[os + 2], w[os + 3], w[os + 4]];
    let is_rex = b[0] & 0xf0 == 0x40;
    let rex = pick(is_rex, b[0], 0);
    // The bytes from the opcode on, before an escape.
    let s = [
        pick(is_rex, b[1], b[0]),
        pick(is_rex, b[2], b[1]),
        pick(is_rex, b[3], b[2]),
    ];
    let (raw, at, mr, sib) = if s[0] == 0x0f {
        if OS {
            return None;
        }
        let at = 1 + usize::from(is_rex);
        (0x100 | usize::from(s[1]), at, s[2], pick(is_rex, b[4], b[3]))
    } else {
        (usize::from(s[0]), os + usize::from(is_rex), s[1], s[2])
    };''', '''    let os = usize::from(OS);
    // Eight bytes from the REX candidate in one word, so that choosing the
    // bytes from the opcode on takes one register.
    let Some(&bytes) = w[os..].first_chunk() else {
        unreachable!()
    };
    let word = u64::from_le_bytes(bytes);
    let is_rex = word & 0xf0 == 0x40;
    let rex = pick(is_rex, word as u8, 0);
    let mut at = os + usize::from(is_rex);
    let mut s = pick(is_rex, word >> 8, word);
    let raw = if s & 0xff == 0x0f {
        if OS {
            return None;
        }
        at += 1;
        s >>= 8;
        0x100 | (s & 0xff) as usize
    } else {
        (s & 0xff) as usize
    };
    let (mr, sib) = ((s >> 8) as u8, (s >> 16) as u8);''')
rep('''    let test = if (raw | 1 == 0xf7) & (mr & 0x30 == 0) {
        TEST_TAILS[raw & 1][variant]
    } else {
        0
    };''', '''    let test = pick(
        (raw | 1 == 0xf7) & (mr & 0x30 == 0),
        TEST_TAILS[raw & 1][variant],
        0,
    );''')
open(p, 'wb').write(s.replace('\n', '\r\n').encode())
print('ok')
