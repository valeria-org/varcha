EDITS = [
("""    let modrm = first.layout.is_none_or(|l| l.modrm());
    let mut e = first;
    if first.layout.is_none() {
        // One test for a miss and the NOP group.
        if usize::from(first.key) <= WIDE_NOP
            && (first.key == 0 || p.extensions_1 & FORCE_RESERVED_NOP != 0)
        {
            return Ok(None);
        }
        let g = (mr >> 3) & 7;
        e = &CACHE[(usize::from(first.key) + usize::from(g)) & (CAPACITY - 1)];
    }
    let Some(layout) = e.layout else {
        return Ok(None);
    };
    // The 90h alias with REX.B and LEA with a register operand, behind one
    // test of the entry.
    if e.prefixes & APART != 0 && (raw == 0x90 && rex & 1 != 0 || raw == 0x8d && mr >= 0xc0) {
        return Ok(None);
    }
    let width = e.widths[usize::from(wide)];
    let mut full = at + short;""",
"""    let modrm = first.layout.is_none_or(|l| l.modrm());
    let mut e = first;
    if first.layout.is_none() {
        // One test for a miss and the NOP group.
        if usize::from(first.key) <= WIDE_NOP
            && (first.key == 0 || p.extensions_1 & FORCE_RESERVED_NOP != 0)
        {
            // The x87 escapes, whose entries are misses, apart.
            if raw & 0xf8 == 0xd8
                && let Some((h, len)) = legacy::x87_long(p, w, rex, at, x)
            {
                return Ok(Some(finish(h, rex, mr, len)));
            }
            return Ok(None);
        }
        let g = (mr >> 3) & 7;
        e = &CACHE[(usize::from(first.key) + usize::from(g)) & (CAPACITY - 1)];
    }
    let Some(layout) = e.layout else {
        return Ok(None);
    };
    // The 90h alias with REX.B and LEA with a register operand, behind one
    // test of the entry.
    if e.prefixes & APART != 0 && (raw == 0x90 && rex & 1 != 0 || raw == 0x8d && mr >= 0xc0) {
        return Ok(None);
    }
    let width = e.widths[usize::from(wide)];
    let mut full = at + short;"""),
]
