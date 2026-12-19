EDITS = [
("""    // The x87 escapes, which have heads of their own.
    let mut b = 0xd8;
    while b < 0xe0 {
        table[b] = SPECIAL;
        b += 1;
    }""",
"""    // The x87 escapes and WAIT, which have heads of their own.
    let mut b = 0xd8;
    while b < 0xe0 {
        table[b] = SPECIAL;
        b += 1;
    }
    table[0x9b] = SPECIAL;"""),
("""        0xd8..=0xdf if X87 && FULL => return x87_head(p, w, at, byte, os, modifiers),""",
"""        0xd8..=0xdf if X87 && FULL => return x87_head(p, w, at, byte, os, modifiers),
        0x9b if X87 && FULL => return Ok(x87_wait(p, at, modifiers)),"""),
("""    Ok(Some((head, mr)))
}
""",
"""    Ok(Some((head, mr)))
}

/// The form ID of WAIT, a head without operands.
const WAIT: u32 = {
    let size = x87::size(32, 0x9b, forms::NONE, false);
    assert!(size == x87::size(16, 0x9b, forms::NONE, false));
    let Ok(f) = x87::form(0x9b, forms::NONE, size, 0) else {
        panic!("WAIT");
    };
    assert!(matches!(f.slots, [forms::Slot::Empty; 3]) && f.subop == 0);
    assert!(matches!(forms::basic_flow(0x9b, forms::NONE, 0), Flow::Next));
    forms::form_id(0x9b, forms::NONE, size, 0, 0)
};

/// WAIT at `at`, for the default feature set, as `x87_head`.
#[inline(always)]
fn x87_wait(p: &Profile, at: usize, modifiers: u64) -> Option<(Head, u8)> {
    if p.options != ALL_FEATURES || modifiers & (LOCK | HINT_F2 | HINT_F3) != 0 {
        return None;
    }
    let head = Head {
        code: WAIT,
        len: at as u8 + 1,
        offset: at as u8,
        flow: Flow::Next,
        layout: Layout::Empty,
        modifiers,
        _abi: 0,
    };
    Some((head, 0))
}
"""),
("""// Every x87 escape, after each prefix set, in both legacy modes and under""",
"""// Every x87 escape and WAIT, after each prefix set, in both legacy modes and under"""),
("""                for op in 0xd8..=0xdf {""", """                for op in (0xd8..=0xdf).chain([0x9b]) {"""),
]
