EDITS = [
("""    table[0x63] = SPECIAL;
    table[0x0f] = SPECIAL;""",
"""    table[0x63] = SPECIAL;
    table[0x0f] = SPECIAL;
    // The x87 escapes, which have heads of their own.
    let mut b = 0xd8;
    while b < 0xe0 {
        table[b] = SPECIAL;
        b += 1;
    }"""),
("""#[inline(always)]
pub(in crate::read::compact) fn recognize<const FULL: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
) -> Result<Option<Head>> {
    recognize_with(p, w, |h| h)
}

/// As `recognize`, applying `finish` to the head. An unprefixed head,
/// the common case, takes a separate copy of the reader and of `finish`
/// in which the selectors are constants.
#[inline(always)]
pub(in crate::read::compact) fn recognize_with<T, const FULL: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
    finish: impl Fn(Head) -> T,
) -> Result<Option<T>> {
    if !enabled(p) {
        return Ok(None);
    }
    let first = w.next(0)?;
    let prefix = PREFIX[usize::from(first)];
    if prefix & !SPECIAL == 0 {
        return Ok(head(p, w, 0, first, false, 0)?.map(|(h, _)| finish(h)));
    }
    // One prefix, the next most common case.
    let second = w.next(1)?;
    if PREFIX[usize::from(second)] & !SPECIAL == 0 {
        let (os, modifiers) = selected(prefix & 0xffff);
        return Ok(head(p, w, 1, second, os, modifiers)?.map(|(h, _)| finish(h)));
    }
    let Some((at, byte, os, modifiers)) = selectors(w)? else {
        return Ok(None);
    };
    Ok(head(p, w, at, byte, os, modifiers)?.map(|(h, _)| finish(h)))
}
""",
"""/// The plain head, without the x87 escapes: its callers bind or expand
/// the head by its layout's slots, which hold no x87 registers.
#[inline(always)]
pub(in crate::read::compact) fn recognize<const FULL: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
) -> Result<Option<Head>> {
    recognize_heads::<_, FULL, false>(p, w, |h| h)
}

/// As `recognize`, applying `finish` to the head, and with the x87
/// escapes of a complete window (`x87_head`), for the summaries and the
/// length scan.
#[inline(always)]
pub(in crate::read::compact) fn recognize_with<T, const FULL: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
    finish: impl Fn(Head) -> T,
) -> Result<Option<T>> {
    recognize_heads::<T, FULL, true>(p, w, finish)
}

/// `recognize_with`, with the x87 heads if `X87`. An unprefixed head,
/// the common case, takes a separate copy of the reader and of `finish`
/// in which the selectors are constants.
#[inline(always)]
fn recognize_heads<T, const FULL: bool, const X87: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
    finish: impl Fn(Head) -> T,
) -> Result<Option<T>> {
    if !enabled(p) {
        return Ok(None);
    }
    let first = w.next(0)?;
    let prefix = PREFIX[usize::from(first)];
    if prefix & !SPECIAL == 0 {
        return Ok(head::<FULL, X87>(p, w, 0, first, false, 0)?.map(|(h, _)| finish(h)));
    }
    // One prefix, the next most common case.
    let second = w.next(1)?;
    if PREFIX[usize::from(second)] & !SPECIAL == 0 {
        let (os, modifiers) = selected(prefix & 0xffff);
        return Ok(head::<FULL, X87>(p, w, 1, second, os, modifiers)?.map(|(h, _)| finish(h)));
    }
    let Some((at, byte, os, modifiers)) = selectors(w)? else {
        return Ok(None);
    };
    Ok(head::<FULL, X87>(p, w, at, byte, os, modifiers)?.map(|(h, _)| finish(h)))
}
"""),
("""/// As `recognize`, with one copy of the reader for every prefixed head,
/// and the byte after the opcode, the ModRM byte of a ModRM layout. The
/// record fill follows the merged head. Two copies measured 0.7 to 1 ns
/// faster per record there than three, while the summaries, which finish
/// each copy separately, keep three.""",
"""/// As `recognize_with`, with one copy of the reader for every prefixed
/// head, and the byte after the opcode, the ModRM byte of a ModRM layout.
/// The record fill follows the merged head. Two copies measured 0.7 to
/// 1 ns faster per record there than three, while the summaries, which
/// finish each copy separately, keep three."""),
("""    let first = w.next(0)?;
    let prefix = PREFIX[usize::from(first)];
    if prefix & !SPECIAL == 0 {
        return head(p, w, 0, first, false, 0);
    }""",
"""    let first = w.next(0)?;
    let prefix = PREFIX[usize::from(first)];
    if prefix & !SPECIAL == 0 {
        return head::<FULL, true>(p, w, 0, first, false, 0);
    }"""),
("""        found
    };
    head(p, w, at, byte, os, modifiers)
}""",
"""        found
    };
    head::<FULL, true>(p, w, at, byte, os, modifiers)
}"""),
("""/// The head after the prefixes: `byte` at `at`, an operand-size override
/// and the other prefixes' modifiers. Also returns the byte after the
/// opcode, the ModRM byte of a ModRM layout, for the record fill.
#[inline(always)]
fn head<const FULL: bool>(""",
"""/// The head after the prefixes: `byte` at `at`, an operand-size override
/// and the other prefixes' modifiers. Also returns the byte after the
/// opcode, the ModRM byte of a ModRM layout, for the record fill. `X87`
/// admits the x87 escapes of a complete window.
#[inline(always)]
fn head<const FULL: bool, const X87: bool>("""),
("""        // 63 is ARPL, never MOVSXD. Other opcode-selecting prefixes and
        // maps require the full reader's operand-dependent validation.
        0x63 => return Ok(None),""",
"""        // 63 is ARPL, never MOVSXD. Other opcode-selecting prefixes and
        // maps require the full reader's operand-dependent validation.
        0x63 => return Ok(None),
        0xd8..=0xdf if X87 && FULL => return x87_head(p, w, at, byte, os, modifiers),"""),
]
