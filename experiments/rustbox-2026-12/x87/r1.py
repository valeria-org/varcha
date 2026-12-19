EDITS = [
("""    t[0x62] = VECTOR;
    t[0xc4] = VECTOR;
    t[0xc5] = VECTOR;""",
"""    t[0x62] = VECTOR;
    t[0xc4] = VECTOR;
    t[0xc5] = VECTOR;
    // A lead 66 leaves with them, for the operand-size heads behind the
    // exit (`opsize_head`).
    t[0x66] = VECTOR;"""),
("""    let b0 = w[0];
    let rex = LEADS[usize::from(b0)];
    if rex & VECTOR != 0 {
        return Ok(None);
    }""",
"""    let b0 = w[0];
    let rex = LEADS[usize::from(b0)];
    if rex & VECTOR != 0 {
        // A lead 66 that starts no vector head: the operand-size heads,
        // out of line, behind the exit that the vector leads already take.
        if b0 == 0x66
            && !super::vector_lead(w)
            && let Some((h, rex, mr)) = opsize_head(p, w)
        {
            let len = usize::from(h.len);
            return Ok(Some(finish(h, rex, mr, len)));
        }
        return Ok(None);
    }"""),
("""/// `recognize_full` after the 0F escape at `at - 1`, with `y` holding the""",
"""/// A head with a lead 66 that starts no vector head in a complete window,
/// as `plain66` and `alignment_full` read it for the out-of-line readers:
/// a plain head with an operand-size override, or alignment padding. Out
/// of line, so that the plain head's exit stays small.
#[inline(never)]
fn opsize_head(p: &Profile, w: &[u8; 16]) -> Option<(Head, u8, u8)> {
    if matches!(w[1], 0x66 | 0x2e | 0x0f) {
        return alignment_full(p, w);
    }
    recognize::<_, true, true>(p, Window::full(w, true), |h, rex, mr| (h, rex, mr))
        .ok()
        .flatten()
}

/// `recognize_full` after the 0F escape at `at - 1`, with `y` holding the"""),
]
