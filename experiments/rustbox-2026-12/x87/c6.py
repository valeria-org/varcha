EDITS = [
("""            // The x87 escapes, whose entries are misses, apart and off the
            // plain heads' path.
            if raw & 0xf8 == 0xd8 {
                core::hint::cold_path();
                if let Some((h, len)) = legacy::x87_long(p, w, rex, at, x) {
                    return Ok(Some(finish(h, rex, mr, len)));
                }
            }
            return Ok(None);""",
"""            return Ok(None);"""),
("""                            let mut want =
                                recognize::<_, true, false>(&p, Window::full(&w, true), key);
                            // The x87 escapes, which `recognize` leaves to the
                            // general reader: their own head.
                            let at = usize::from(w[0] & 0xf0 == 0x40);
                            if !escape && w[at] & 0xf8 == 0xd8 {
                                assert_eq!(want, Ok(None));
                                let rex = if at == 1 { w[0] } else { 0 };
                                let x = u64::from_le_bytes(*w[at..].first_chunk().unwrap());
                                want = Ok(legacy::x87_long(&p, &w, rex, at, x)
                                    .map(|(h, _)| key(h, rex, (x >> 8) as u8)));
                            }""",
"""                            let want = recognize::<_, true, false>(&p, Window::full(&w, true), key);"""),
("""/// The length of a plain head of one opcode byte without REX.W, from the""",
"""/// An x87 head in a complete long-mode window without an operand-size
/// override, which the plain heads leave to their callers, with the REX
/// byte or zero, the ModRM byte and the length, as `plain_record` gives
/// them. The cache entries of the escapes are misses.
#[inline(always)]
pub(in crate::read) fn x87_record<T>(
    p: &Profile,
    w: &[u8; 16],
    finish: impl FnOnce(Head, u8, u8, usize) -> T,
) -> Option<T> {
    debug_assert_eq!(p.mode, 64);
    let is_rex = w[0] & 0xf0 == 0x40;
    let at = usize::from(is_rex);
    if w[at] & 0xf8 != 0xd8 || p.extensions_1 & KNC != 0 {
        return None;
    }
    let rex = if is_rex { w[0] } else { 0 };
    let x = u64::from_le_bytes(*w[at..].first_chunk().unwrap());
    let (h, len) = legacy::x87_long(p, w, rex, at, x)?;
    Some(finish(h, rex, (x >> 8) as u8, len))
}

/// The length of a plain head of one opcode byte without REX.W, from the"""),
]
