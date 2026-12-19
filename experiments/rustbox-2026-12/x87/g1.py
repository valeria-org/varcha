EDITS = [
("""        {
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
"""        {
            // The x87 escapes, whose entries are misses, apart.
            if X87 && raw & 0xf8 == 0xd8 {
                return x87_full(p, w, rex, at, x, finish);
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
