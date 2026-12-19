p = 'backends/x86/src/read/compact/index.rs'
s = open(p, 'rb').read().decode().replace('\r\n', '\n')
def rep(old, new):
    global s
    assert s.count(old) == 1, old[:60]
    s = s.replace(old, new)
rep('''    let mut keys = [MISS; CAPACITY];
    // 0F 1F /0 as a group of one form.
    keys[0x11f] = Entry {
        key: WIDE_NOP as u16,
        ..MISS
    };
    keys[WIDE_NOP] = entry(0x11f, 0);
''', '''    let mut keys = [MISS; CAPACITY];
    // 0F 1F /0 as a group of one form.
    keys[WIDE_NOP] = entry(0x11f, 0);
    keys[0x11f] = group_head(&keys, 0x11f, WIDE_NOP);
''')
rep('''        } else if forms::grouped(op) {
            keys[if raw == 0x82 { LEGACY_82 } else { raw }] = Entry {
                key: base as u16,
                ..MISS
            };
            let mut g = 0;
            while g < 8 {
                keys[base + g] = entry(op, g as u8);
                g += 1;
            }
            base += 8;''', '''        } else if forms::grouped(op) {
            let mut g = 0;
            while g < 8 {
                keys[base + g] = entry(op, g as u8);
                g += 1;
            }
            keys[if raw == 0x82 { LEGACY_82 } else { raw }] = group_head(&keys, op, base);
            base += 8;''')
rep('''// Constant rather than static tables: inlined readers in other crates
// address a promoted copy directly instead of through an import slot.
const CACHE: &[Entry; CAPACITY] = &{''', '''/// The first entry of the group `op`, whose eight entries in `keys` start
/// at `base`: their offset, and for each variant the tail its members
/// share, so that a head's length need not wait on its member's entry.
/// Of F6 and F7 only TEST, /0 and /1, has an immediate (`TEST_TAILS`);
/// their first entries hold the other members' tails.
const fn group_head(keys: &[Entry; CAPACITY], op: u16, base: usize) -> Entry {
    let mut widths = [Width(0); 3];
    let mut v = 0;
    while v < 3 {
        widths[v] = Width(group_tail(keys, op, base, v, false));
        v += 1;
    }
    Entry {
        key: base as u16,
        widths,
        ..MISS
    }
}

/// The tail of variant `v` that the members of the group `op` at `base`
/// share. For F6 and F7 `test` selects /0 and /1, TEST, or the others.
const fn group_tail(keys: &[Entry; CAPACITY], op: u16, base: usize, v: usize, test: bool) -> u8 {
    let split = matches!(op, 0xf6 | 0xf7);
    assert!(split || !test);
    let mut tail = None;
    let mut g = 0;
    while g < 8 {
        let e = keys[base + g];
        if let Some(layout) = e.layout {
            // A group head has ModRM.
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
    }
    match tail {
        Some(t) => t,
        None => 0,
    }
}

/// The tails of TEST in F6 and F7 by variant, the only members of their
/// groups with an immediate.
const TEST_TAILS: [[u8; 3]; 2] = {
    let mut table = [[0; 3]; 2];
    let mut v = 0;
    while v < 3 {
        table[0][v] = group_tail(CACHE, 0xf6, CACHE[0xf6].key as usize, v, true);
        table[1][v] = group_tail(CACHE, 0xf7, CACHE[0xf7].key as usize, v, true);
        v += 1;
    }
    table
};

// Constant rather than static tables: inlined readers in other crates
// address a promoted copy directly instead of through an import slot.
const CACHE: &[Entry; CAPACITY] = &{''')
rep('''    let mr = w.at(end);
    let mut e = &CACHE[raw];
    if e.layout.is_none() {''', '''    let mr = w.at(end);
    let top = &CACHE[raw];
    let mut e = top;
    if e.layout.is_none() {''')
rep('''    let no_base = mr & 0xc7 == 4 && w.at(end + 1) & 7 == 5;
    let len = usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    end += if layout.modrm() { len } else { 0 };
    let variant = if rex & 8 != 0 { 1 } else { usize::from(os) * 2 };
    let width = e.widths[variant];
    let full = end + width.tail();''', '''    let no_base = mr & 0xc7 == 4 && w.at(end + 1) & 7 == 5;
    let len = usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    // The length from the first entry, not a group member's: a group head
    // has ModRM, and its members share their tails but for TEST.
    debug_assert_eq!(top.layout.is_none_or(|l| l.modrm()), layout.modrm());
    end += if top.layout.is_none_or(|l| l.modrm()) {
        len
    } else {
        0
    };
    let variant = if rex & 8 != 0 { 1 } else { usize::from(os) * 2 };
    let width = e.widths[variant];
    let mut tail = top.widths[variant].tail();
    if raw | 1 == 0xf7 && mr & 0x30 == 0 {
        core::hint::cold_path();
        tail += usize::from(TEST_TAILS[raw & 1][variant]);
    }
    debug_assert_eq!(tail, width.tail());
    let full = end + tail;''')
open(p, 'wb').write(s.replace('\n', '\r\n').encode())
print('ok')
