EDITS = [
("""/// An x87 head in a complete long-mode window without an operand-size""",
"""/// A plain head with a lead 66 in a complete long-mode window, as
/// `recognize` reads it with the override (`plain66`), with the REX byte
/// or zero and the byte after the opcode: the bytes at fixed positions
/// rather than through the window's reads, for `other_inst`.
#[inline(always)]
pub(in crate::read) fn opsize_full(p: &Profile, w: &[u8; 16]) -> Option<(Head, u8, u8)> {
    debug_assert!(p.mode == 64 && w[0] == 0x66);
    if p.extensions_1 & KNC != 0 {
        return None;
    }
    let is_rex = w[1] & 0xf0 == 0x40;
    let rex = if is_rex { w[1] } else { 0 };
    let at = 1 + usize::from(is_rex);
    let raw = usize::from(w[at]);
    if raw == 0x0f {
        return None;
    }
    let mr = w[at + 1];
    let mut e = &CACHE[raw];
    if e.layout.is_none() {
        // One test for a miss and the NOP group.
        if usize::from(e.key) <= WIDE_NOP
            && (e.key == 0 || p.extensions_1 & FORCE_RESERVED_NOP != 0)
        {
            return None;
        }
        e = &CACHE[(usize::from(e.key) + usize::from(mr >> 3)) & (CAPACITY - 1)];
    }
    let layout = e.layout?;
    if e.flow != Flow::Next
        || e.prefixes & APART != 0 && (raw == 0x90 && rex & 1 != 0 || raw == 0x8d && mr >= 0xc0)
    {
        return None;
    }
    let width = e.widths[if rex & 8 != 0 { 1 } else { 2 }];
    let no_base = mr & 0xc7 == 4 && w[(at + 2) & 15] & 7 == 5;
    let address = usize::from(ADDRESS[usize::from(mr)]) + 4 * usize::from(no_base);
    let full = at + 1 + width.tail() + if layout.modrm() { address } else { 0 };
    debug_assert!(full <= 15);
    let head = Head {
        code: u32::from(e.key) | forms::size_bits(width.tag()),
        len: full as u8,
        offset: at as u8,
        flow: e.flow,
        layout,
        modifiers: 0,
        _abi: 0,
    };
    Some((head, rex, mr))
}

/// An x87 head in a complete long-mode window without an operand-size"""),
# test: opsize_full matches recognize with the override, in full_heads_match_recognize
("""                            let got = recognize_full(&p, &w, |h, rex, mr, len| {""",
"""                            if w[0] == 0x66 {
                                assert!(
                                    opsize_full(&p, &w).map(|(h, rex, mr)| key(h, rex, mr))
                                        == recognize::<_, true, true>(
                                            &p,
                                            Window::full(&w, true),
                                            key
                                        )
                                        .unwrap(),
                                    "{w:02x?}"
                                );
                            }
                            let got = recognize_full(&p, &w, |h, rex, mr, len| {"""),
]
