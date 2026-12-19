p = 'backends/x86/src/read/compact/index.rs'
s = open(p, 'rb').read().decode().replace('\r\n', '\n')
def rep(old, new):
    global s
    assert s.count(old) == 1, old[:60]
    s = s.replace(old, new)
rep('''/// For each opcode below 200h and each variant of `Entry::widths`, the
/// bytes a plain head has after its opcode other than ModRM and its
/// address, and `HAS_MODRM` for a head with ModRM: those of its form or,
/// for a group, those its members share. Of F6 and F7 only TEST, /0 and
/// /1, has an immediate; the byte gives its tail. One load gives the
/// length, so that the next instruction's start need not wait on the
/// form's entry and a group member's after it.''', '''/// For each opcode below 200h and each variant of `Entry::widths`, the
/// bytes a plain head has after its opcode other than ModRM and its
/// address, and `HAS_MODRM` for a head with ModRM: those of its form or,
/// for a group, those its members share. Of F6 and F7 only TEST, /0 and
/// /1, has an immediate (`TEST_TAILS`); the byte gives the others' tail.
/// One load gives the length, so that the next instruction's start need
/// not wait on the form's entry and a group member's after it.''')
rep('''                None if e.key != 0 => group_tail(raw as u16, e.key as usize, v) | HAS_MODRM,''',
    '''                None if e.key != 0 => group_tail(raw as u16, e.key as usize, v, false) | HAS_MODRM,''')
rep('''/// The tail of variant `v` that the members of the group of opcode `op`,
/// whose entries start at `base`, share: for F6 and F7 that of /0 and /1.
const fn group_tail(op: u16, base: usize, v: usize) -> u8 {
    let test = matches!(op, 0xf6 | 0xf7);
    let mut tail = None;
    let mut g = 0;
    while g < 8 {
        let e = CACHE[base + g];
        if let Some(layout) = e.layout {
            assert!(layout.modrm());
            let t = e.widths[v].tail() as u8;
            if test && g >= 2 {
                assert!(t == 0);
            } else if let Some(shared) = tail {
                assert!(shared == t);
            } else {
                tail = Some(t);
            }
        }
        g += 1;
    }''', '''/// The tails of TEST in F6 and F7 by variant, the only members of their
/// groups with an immediate.
const TEST_TAILS: [[u8; 3]; 2] = {
    let mut table = [[0; 3]; 2];
    let mut v = 0;
    while v < 3 {
        table[0][v] = group_tail(0xf6, CACHE[0xf6].key as usize, v, true);
        table[1][v] = group_tail(0xf7, CACHE[0xf7].key as usize, v, true);
        v += 1;
    }
    table
};

/// The tail of variant `v` that the members of the group of opcode `op`,
/// whose entries start at `base`, share. For F6 and F7 `test` selects /0
/// and /1, TEST, or the other members.
const fn group_tail(op: u16, base: usize, v: usize, test: bool) -> u8 {
    let split = matches!(op, 0xf6 | 0xf7);
    assert!(split || !test);
    let mut tail = None;
    let mut g = 0;
    while g < 8 {
        let e = CACHE[base + g];
        if let Some(layout) = e.layout {
            assert!(layout.modrm());
            let t = e.widths[v].tail() as u8;
            if split && (g < 2) != test {
                // The other part.
            } else if let Some(shared) = tail {
                assert!(shared == t);
            } else {
                tail = Some(t);
            }
        }
        g += 1;
    }''')
rep('''    let lengths = LENGTHS[raw & (PRIMARY - 1)][variant];
    let modrm = lengths & HAS_MODRM != 0;
    let tail = usize::from(lengths & if (raw | 1 == 0xf7) & (mr & 0x30 != 0) { 0 } else { 15 });
    let no_base = (mr & 0xc7 == 4) & (sib & 7 == 5);
    let address = usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    let full = at + 1 + if modrm { address } else { 0 } + tail;''', '''    let lengths = LENGTHS[raw & (PRIMARY - 1)][variant];
    let test = if (raw | 1 == 0xf7) & (mr & 0x30 == 0) {
        TEST_TAILS[raw & 1][variant]
    } else {
        0
    };
    let no_base = (mr & 0xc7 == 4) & (sib & 7 == 5);
    let address = usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    // The terms known first are added last.
    let modrm = lengths & HAS_MODRM != 0;
    let tail = usize::from(lengths & 15) + usize::from(test);
    let full = (if modrm { address } else { 0 } + tail) + (at + 1);''')
open(p, 'wb').write(s.replace('\n', '\r\n').encode())
print('ok')
