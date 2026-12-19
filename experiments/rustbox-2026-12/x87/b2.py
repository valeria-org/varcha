EDITS = [
("""/// The plain head, without the x87 escapes: its callers bind or expand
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
fn recognize_heads<T, const FULL: bool, const X87: bool>(""",
"""/// The plain head, with the x87 escapes of a complete window
/// (`x87_head`).
#[inline(always)]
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
pub(in crate::read::compact) fn recognize_with<T, const FULL: bool>("""),
("""        return Ok(head::<FULL, X87>(p, w, 0, first, false, 0)?.map(|(h, _)| finish(h)));""",
"""        return Ok(head(p, w, 0, first, false, 0)?.map(|(h, _)| finish(h)));"""),
("""        return Ok(head::<FULL, X87>(p, w, 1, second, os, modifiers)?.map(|(h, _)| finish(h)));""",
"""        return Ok(head(p, w, 1, second, os, modifiers)?.map(|(h, _)| finish(h)));"""),
("""    Ok(head::<FULL, X87>(p, w, at, byte, os, modifiers)?.map(|(h, _)| finish(h)))""",
"""    Ok(head(p, w, at, byte, os, modifiers)?.map(|(h, _)| finish(h)))"""),
("""/// As `recognize_with`, with one copy of the reader for every prefixed
/// head, and the byte after the opcode, the ModRM byte of a ModRM layout.
/// The record fill follows the merged head. Two copies measured 0.7 to
/// 1 ns faster per record there than three, while the summaries, which
/// finish each copy separately, keep three.""",
"""/// As `recognize`, with one copy of the reader for every prefixed head,
/// and the byte after the opcode, the ModRM byte of a ModRM layout. The
/// record fill follows the merged head. Two copies measured 0.7 to 1 ns
/// faster per record there than three, while the summaries, which finish
/// each copy separately, keep three."""),
("""        return head::<FULL, true>(p, w, 0, first, false, 0);""", """        return head(p, w, 0, first, false, 0);"""),
("""    head::<FULL, true>(p, w, at, byte, os, modifiers)
}""", """    head(p, w, at, byte, os, modifiers)
}"""),
("""/// opcode, the ModRM byte of a ModRM layout, for the record fill. `X87`
/// admits the x87 escapes of a complete window.
#[inline(always)]
fn head<const FULL: bool, const X87: bool>(""",
"""/// opcode, the ModRM byte of a ModRM layout, for the record fill.
#[inline(always)]
fn head<const FULL: bool>("""),
("""        0xd8..=0xdf if X87 && FULL => return x87_head(p, w, at, byte, os, modifiers),""",
"""        0xd8..=0xdf if FULL => return x87_head(p, w, at, byte, os, modifiers),"""),
]
