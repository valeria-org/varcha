EDITS = [
("""    fn available(self, p: &Profile) -> bool {
        debug_assert!(self.code & 0x3ff != 0x82 || p.mode != 64);
        self.modifiers & INVALID_LOCK == 0
            && (p.options & NO_CMOV == 0 || !matches!(self.code & 0x3ff, 0x140..=0x14f))
    }""",
"""    fn available(self, p: &Profile) -> bool {
        debug_assert!(self.code & 0x3ff != 0x82 || p.mode != 64);
        self.modifiers & INVALID_LOCK == 0
            && (p.options & (NO_CMOV | NO_X87 | NO_SSE3) == 0 || restricted(p, self.code))
    }"""),
("""/// Mnemonic of a validated plain form.""",
"""/// Whether a plain head's form is available under a profile with
/// `NO_CMOV`, `NO_X87` or `NO_SSE3`, as `forms::available` decides: CMOVcc,
/// and the long-mode x87 heads of the plain cache, which take every
/// profile. Out of line: the default feature set never asks.
#[cold]
#[inline(never)]
fn restricted(p: &Profile, code: u32) -> bool {
    let op = code & 0x3ff;
    let g = (code >> 10) & 15;
    let no = |option| p.options & option != 0;
    !(no(NO_CMOV) && matches!(op, 0x140..=0x14f)
        || no(NO_X87) && matches!(op, 0x9b | 0xd8..=0xdf)
        || no(NO_SSE3) && g == 1 && matches!(op, 0xdb | 0xdd | 0xdf)
        || no(NO_CMOV) && matches!((op, g), (0xda | 0xdb, 8..=11) | (0xdb | 0xdf, 13 | 14)))
}

/// Mnemonic of a validated plain form."""),
]
