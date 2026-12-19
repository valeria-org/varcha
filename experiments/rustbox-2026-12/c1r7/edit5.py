p = 'backends/x86/src/read/compact/index.rs'
s = open(p, 'rb').read().decode().replace('\r\n', '\n')
def rep(old, new):
    global s
    assert s.count(old) == 1, old[:60]
    s = s.replace(old, new)
rep('''    // Both operands are local values. Avoid branching on REX.B alone for
    // the rare 90h alias or on every LEA before checking its ModRM.
    if (raw == 0x90) & (word & 0xf1 == 0x41) {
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
    let layout = e.layout?;
    if OS && e.flow != Flow::Next {
        return None;
    }
    if (raw == 0x8d) & (mr >= 0xc0) {
        return None;
    }
    let width = e.widths[variant];''', '''    // The form's entry, or a group member's, without a branch, and one
    // test for every case left to the other readers, so that no value
    // waits across a branch: a miss, the NOP group under reserved NOPs, a
    // missing member, the 90h alias with REX.B and LEA with a register.
    let top = &CACHE[raw];
    let group = top.layout.is_none();
    let g = (mr >> 3) & 7;
    let member = &CACHE[(usize::from(top.key) + usize::from(g)) & (CAPACITY - 1)];
    let e = pick(group, member, top);
    let reserved = p.extensions_hi & FORCE_RESERVED_NOP != 0;
    let miss = group & (usize::from(top.key) <= WIDE_NOP) & ((top.key == 0) | reserved)
        | (raw == 0x90) & (word & 0xf1 == 0x41)
        | (raw == 0x8d) & (mr >= 0xc0)
        | OS & (e.flow != Flow::Next);
    let layout = match e.layout {
        Some(layout) if !miss => layout,
        _ => return None,
    };
    let width = e.widths[variant];''')
open(p, 'wb').write(s.replace('\n', '\r\n').encode())
print('ok')
