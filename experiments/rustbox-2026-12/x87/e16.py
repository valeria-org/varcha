EDITS = [
("""    // The x87 escapes and WAIT, which have heads of their own.
    let mut b = 0xd8;
    while b < 0xe0 {
        table[b] = SPECIAL;
        b += 1;
    }
    table[0x9b] = SPECIAL;""",
"""    // The x87 escapes, which have heads of their own.
    let mut b = 0xd8;
    while b < 0xe0 {
        table[b] = SPECIAL;
        b += 1;
    }"""),
("""        0x9b if X87 && FULL => return Ok(x87_wait(p, at, modifiers)),
""", ""),
("""    if e.layout.is_none() {
        if e.key == 0 || !w.has(end) && modifiers & (LOCK | HINT_F2 | HINT_F3) != 0 {
            return Ok(None);
        }""",
"""    if e.layout.is_none() {
        if e.key == 0 || !w.has(end) && modifiers & (LOCK | HINT_F2 | HINT_F3) != 0 {
            // WAIT, whose entry is a miss, beside the x87 heads.
            if X87 && FULL && byte == 0x9b {
                return Ok(x87_wait(p, at, modifiers));
            }
            return Ok(None);
        }"""),
("""/// The form ID of WAIT, a head without operands.
const WAIT: u32 = {""",
"""/// The form ID of WAIT, a head without operands, whose cache entry is a
/// miss.
const WAIT: u32 = {
    assert!(CACHE[0x9b].key == 0 && CACHE[0x9b].layout.is_none());"""),
]
