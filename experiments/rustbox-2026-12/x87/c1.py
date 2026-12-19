EDITS = [
("""// a `RegRm` head and ST(i) and ST0 an `RmReg` head; FNSTSW AX is an `Rm`
// head of a word register. Zero for a reserved escape and for the
// historical ones, whose availability depends on the profile: the general
// reader decides those.
const X87_LAYOUT: u32 = 18;
const X87_SHORT: u32 = 20;""",
"""// a `RegRm` head and ST(i) and ST0 an `RmReg` head; FNSTSW AX is an `Rm`
// head of a word register, marked by bit 24, which REX.B would change.
// Zero for a reserved escape and for the historical ones, whose
// availability depends on the profile: the general reader decides those.
const X87_LAYOUT: u32 = 18;
const X87_SHORT: u32 = 20;
const X87_AX: u32 = 1 << 24;"""),
("""            let layout = match f.slots {
                [Empty, Empty, Empty] => 0,
                [Rm(_) | Stack, Empty, Empty] => 1,
                [Fixed(r), Empty, Empty] if r.0 == Register::AX.0 && rm == 0 => 1,""",
"""            let layout = match f.slots {
                [Empty, Empty, Empty] => 0,
                [Rm(_) | Stack, Empty, Empty] => 1,
                [Fixed(r), Empty, Empty] if r.0 == Register::AX.0 && rm == 0 => 1 | X87_AX >> 18,"""),
("""            assert!(matches!(X87_LAYOUTS[layout as usize], Layout::Rm) == (layout == 1));""",
"""            assert!(matches!(X87_LAYOUTS[layout as usize & 3], Layout::Rm) == (layout & 3 == 1));"""),
("""    Ok(Some((head, mr)))
}
""",
"""    Ok(Some((head, mr)))
}

/// An x87 escape in a complete long-mode window without an operand-size
/// override, at `at` after the REX byte `rex` or none, with `x` holding
/// the bytes from the escape on; as `x87_head`, with the length as a word.
/// The x87 rows of `REG_FIELDS` and `LOW_FIELDS` ignore REX, as the
/// general reader does; FNSTSW AX with REX.B misses.
#[inline(always)]
pub(in crate::read::compact) fn x87_long(
    p: &Profile,
    w: &[u8; 16],
    rex: u8,
    at: usize,
    x: u64,
) -> Option<(Head, usize)> {
    let mr = (x >> 8) as u8;
    let e = X87_HEADS[(x as usize & 7) << 8 | usize::from(mr)];
    if e == 0
        || p.options != ALL_FEATURES
        || !enabled(p)
        || rex & 1 != 0 && e & X87_AX != 0
    {
        return None;
    }
    let no_base = mr & 0xc7 == 4 && w[(at + 2) & 15] & 7 == 5;
    let len = at + 1 + usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    debug_assert!(len <= 15);
    let head = Head {
        code: e & X87_CODE,
        len: len as u8,
        offset: at as u8,
        flow: Flow::Next,
        layout: X87_LAYOUTS[(e >> X87_LAYOUT) as usize & 3],
        modifiers: 0,
        _abi: 0,
    };
    Some((head, len))
}
"""),
]
