EDITS = [
("""/// `recognize_full` after the 0F escape at `at - 1`, with `y` holding the
/// bytes from the opcode on.""",
"""/// `recognize_full` for an x87 escape at `at`, with `x` holding the bytes
/// from it on, apart from the plain heads.
#[inline(never)]
fn x87_full<T>(
    p: &Profile,
    w: &[u8; 16],
    rex: u8,
    at: usize,
    x: u64,
    finish: impl FnOnce(Head, u8, u8, usize) -> T,
) -> Result<Option<T>> {
    Ok(legacy::x87_long(p, w, rex, at, x).map(|(h, len)| finish(h, rex, (x >> 8) as u8, len)))
}

/// `recognize_full` after the 0F escape at `at - 1`, with `y` holding the
/// bytes from the opcode on."""),
]
