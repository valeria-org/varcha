import re
p = 'backends/x86/src/read/compact/index.rs'
s = open(p, 'rb').read().decode().replace('\r\n', '\n')
# 1. restore CACHE construction of group heads
s = s.replace('''    keys[WIDE_NOP] = entry(0x11f, 0);
    keys[0x11f] = group_head(&keys, 0x11f, WIDE_NOP);
''', '''    keys[0x11f] = Entry {
        key: WIDE_NOP as u16,
        ..MISS
    };
    keys[WIDE_NOP] = entry(0x11f, 0);
''')
s = s.replace('''        } else if forms::grouped(op) {
            let mut g = 0;
            while g < 8 {
                keys[base + g] = entry(op, g as u8);
                g += 1;
            }
            keys[if raw == 0x82 { LEGACY_82 } else { raw }] = group_head(&keys, op, base);
            base += 8;''', '''        } else if forms::grouped(op) {
            keys[if raw == 0x82 { LEGACY_82 } else { raw }] = Entry {
                key: base as u16,
                ..MISS
            };
            let mut g = 0;
            while g < 8 {
                keys[base + g] = entry(op, g as u8);
                g += 1;
            }
            base += 8;''')
# 2. replace group_head with LENGTHS after CACHE
start = s.index('/// Whether only /0 and /1 of the group `op` have an immediate')
end = s.index('// Constant rather than static tables: inlined readers')
s = s[:start] + s[end:]
anchor = '''    keys[LEGACY_NOP] = keys[0x90];
    keys
};
'''
assert s.count(anchor) == 1
s = s.replace(anchor, anchor + '''
/// Set in a `LENGTHS` byte for a head with ModRM.
const HAS_MODRM: u8 = 0x80;

/// For each opcode below 200h and each variant of `Entry::widths`, the
/// bytes a plain head has after its opcode other than ModRM and its
/// address, and `HAS_MODRM` for a head with ModRM: those of its form or,
/// for a group, those its members share. Of F6 and F7 only TEST, /0 and
/// /1, has an immediate; the byte gives its tail. One load gives the
/// length, so that the next instruction's start need not wait on the
/// form's entry and a group member's after it.
const LENGTHS: &[[u8; 4]; PRIMARY] = &{
    let mut table = [[0; 4]; PRIMARY];
    let mut raw = 0;
    while raw < PRIMARY {
        let e = CACHE[raw];
        let mut v = 0;
        while v < 3 {
            table[raw][v] = match e.layout {
                Some(layout) => e.widths[v].tail() as u8 | HAS_MODRM * layout.modrm() as u8,
                None if e.key != 0 => group_tail(raw as u16, usize::from(e.key), v) | HAS_MODRM,
                None => 0,
            };
            v += 1;
        }
        raw += 1;
    }
    table
};

/// The tail of variant `v` that the members of the group of opcode `op`,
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
    }
    match tail {
        Some(t) => t,
        None => 0,
    }
}
''')
# 3. recognize_full body: length from LENGTHS
old_len = '''    let variant = if rex & 8 != 0 { 1 } else { os * 2 };
    // The length from the first entry: a group head has ModRM, and of F6
    // and F7 only /0 and /1 have an immediate.
    let modrm = top.layout.is_none_or(|l| l.modrm());
    let tail = if (raw | 1 == 0xf7) & (mr & 0x30 != 0) {
        0
    } else {
        top.widths[variant].tail()
    };
    let no_base = (mr & 0xc7 == 4) & (sib & 7 == 5);
    let address = usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    let full = at + 1 + if modrm { address } else { 0 } + tail;
    let width = e.widths[variant];
    debug_assert_eq!(width.tail(), tail);
    debug_assert!(full <= 15);
'''
assert s.count(old_len) == 1
s = s.replace(old_len, '''    let width = e.widths[variant];
    debug_assert_eq!(width.tail(), tail);
    debug_assert_eq!(layout.modrm(), modrm);
    debug_assert!(full <= 15);
''')
old_top = '''    // Both operands are local values. Avoid branching on REX.B alone for
    // the rare 90h alias or on every LEA before checking its ModRM.
    if (raw == 0x90) & (rex & 1 != 0) {
        return None;
    }
    let top = &CACHE[raw];
    let mut e = top;
    if top.layout.is_none() {
        // One test for a miss and the NOP group.
        if usize::from(top.key) <= WIDE_NOP
            && (top.key == 0 || p.extensions_hi & FORCE_RESERVED_NOP != 0)
        {
            return None;
        }
        let g = (mr >> 3) & 7;
        e = &CACHE[(usize::from(top.key) + usize::from(g)) & (CAPACITY - 1)];
    }
'''
assert s.count(old_top) == 1
s = s.replace(old_top, '''    // The length first, from the fewest loads: the next start waits on it.
    let variant = if rex & 8 != 0 { 1 } else { os * 2 };
    let lengths = LENGTHS[raw & (PRIMARY - 1)][variant];
    let modrm = lengths & HAS_MODRM != 0;
    let tail = usize::from(lengths & if (raw | 1 == 0xf7) & (mr & 0x30 != 0) { 0 } else { 15 });
    let no_base = (mr & 0xc7 == 4) & (sib & 7 == 5);
    let address = usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    let full = at + 1 + if modrm { address } else { 0 } + tail;
    // Both operands are local values. Avoid branching on REX.B alone for
    // the rare 90h alias or on every LEA before checking its ModRM.
    if (raw == 0x90) & (rex & 1 != 0) {
        return None;
    }
    let mut e = &CACHE[raw];
    if e.layout.is_none() {
        // One test for a miss and the NOP group.
        if usize::from(e.key) <= WIDE_NOP
            && (e.key == 0 || p.extensions_hi & FORCE_RESERVED_NOP != 0)
        {
            return None;
        }
        let g = (mr >> 3) & 7;
        e = &CACHE[(usize::from(e.key) + usize::from(g)) & (CAPACITY - 1)];
    }
''')
s = s.replace('''/// positions, rather than read at the position it gives, and a group
/// head's length comes from its first entry rather than its member's.''', '''/// positions, rather than read at the position it gives, and the length
/// comes from one `LENGTHS` byte rather than the form's entry.''')
open(p, 'wb').write(s.replace('\n', '\r\n').encode())
print('ok')
