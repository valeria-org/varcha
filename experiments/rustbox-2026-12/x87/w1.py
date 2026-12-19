EDITS = [
("""/// An x87 escape in a complete long-mode window without an operand-size""",
"""/// The form ID of WAIT, a head without operands, whose cache entry is a
/// miss.
const WAIT: u32 = {
    use forms::Slot::Empty;
    assert!(CACHE[0x9b].key == 0 && CACHE[0x9b].layout.is_none());
    let size = x87::size(32, 0x9b, forms::NONE, false);
    assert!(size == x87::size(16, 0x9b, forms::NONE, false));
    let Ok(f) = x87::form(0x9b, forms::NONE, size, 0) else {
        panic!("WAIT");
    };
    assert!(matches!(f.slots, [Empty, Empty, Empty]) && f.subop == 0);
    assert!(matches!(forms::basic_flow(0x9b, forms::NONE, 0), Flow::Next));
    forms::form_id(0x9b, forms::NONE, size, 0, 0)
};

/// WAIT without prefixes, in any mode and under the default feature set,
/// for the readers off the inline heads' path: an arm in the inline heads
/// moved the 16- and 32-bit loops' code (see benchmarks/inst/X87.md).
#[inline]
pub(in crate::read::compact) fn wait(p: &Profile) -> Option<Head> {
    if p.options != ALL_FEATURES || !enabled(p) {
        return None;
    }
    Some(Head {
        code: WAIT,
        len: 1,
        offset: 0,
        flow: Flow::Next,
        layout: Layout::Empty,
        modifiers: 0,
        _abi: 0,
    })
}

/// An x87 escape in a complete long-mode window without an operand-size"""),
]
