EDITS = [
("""/// The caller strips 66h when overridden by REX.W. Zero denotes a reserved group.
pub(super) fn size(mode: u32, op: u16, g: u8, os: bool) -> u8 {""",
"""/// The caller strips 66h when overridden by REX.W. Zero denotes a reserved group.
pub(super) const fn size(mode: u32, op: u16, g: u8, os: bool) -> u8 {"""),
("""fn memory_name(op: u16, g: u8) -> Result<&'static str> {""",
"""const fn memory_name(op: u16, g: u8) -> Result<&'static str> {"""),
("""pub(super) fn form(op: u16, g: u8, s: u8, rm: u8) -> Result<Form> {""",
"""/// The form of an escape: constant, so that the compact reader's x87
/// heads are built from it.
pub(super) const fn form(op: u16, g: u8, s: u8, rm: u8) -> Result<Form> {"""),
("""    let group = usize::from(g & 7);""", """    let group = (g & 7) as usize;"""),
("""        _ if g < 8 => (memory_name(op, g)?, [Rm(s), Empty, Empty]),""",
"""        _ if g < 8 => match memory_name(op, g) {
            Ok(name) => (name, [Rm(s), Empty, Empty]),
            Err(e) => return Err(e),
        },"""),
("""        0xda | 0xdb if group < 4 => (MOVE[group + usize::from(op == 0xdb) * 4], top_first),""",
"""        0xda | 0xdb if group < 4 => (MOVE[group + (op == 0xdb) as usize * 4], top_first),"""),
("""    let subop = if g >= 8 && op != 0x9b && !slots.contains(&Stack) {""",
"""    let stack = matches!(slots[0], Stack) || matches!(slots[1], Stack);
    let subop = if g >= 8 && op != 0x9b && !stack {"""),
]
