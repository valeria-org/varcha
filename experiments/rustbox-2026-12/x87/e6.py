EDITS = [
("""/// `REG_IDS` by size tag and a ModRM byte's reg field with the REX byte's
/// presence and R bits, each in place: `tag << 7 | rex & 0x44 | mr & 0x38`,
/// so that the fill takes the reg operand with three operations and one
/// load instead of a row address and a field index.
const REG_FIELDS: &[u16; 2048] = &{
    let mut table = [0; 2048];
    let mut n = 0;
    while n < 2048 {
        let (tag, i) = (n >> 7, n & 127);
        let field = (i >> 3) & 7 | (i & 4) << 1;
        table[n] = REG_IDS[tag << 1 | i >> 6][field];
        n += 1;
    }
    table
};""",
"""/// `REG_IDS` by size tag and a ModRM byte's reg field with the REX byte's
/// presence and R bits, each in place: `tag << 7 | rex & 0x44 | mr & 0x38`,
/// so that the fill takes the reg operand with three operations and one
/// load instead of a row address and a field index. The size tag of the
/// x87 registers gives ST0, the fixed operand of an x87 register head,
/// whose ModRM.reg selects the operation.
const REG_FIELDS: &[u16; 2048] = &{
    let mut table = [0; 2048];
    let mut n = 0;
    while n < 2048 {
        let (tag, i) = (n >> 7, n & 127);
        let field = (i >> 3) & 7 | (i & 4) << 1;
        table[n] = REG_IDS[tag << 1 | i >> 6][field];
        if tag == X87_TAG {
            table[n] = Register::ST0.0;
        }
        n += 1;
    }
    table
};

/// The size tag of an x87 register, which no general or XMM register has.
const X87_TAG: usize = forms::size_tag(10) as usize;
const _: () = assert!(REG_IDS[X87_TAG << 1][0] == 0 && REG_IDS[X87_TAG << 1 | 1][0] == 0);"""),
("""/// `REG_IDS` by size tag and a field in the low three bits of ModRM.rm or
/// the opcode, shifted up by one, with the REX byte's presence and B bits
/// in place: `tag << 7 | rex & 0x41 | (field & 7) << 1`.
const LOW_FIELDS: &[u16; 2048] = &{
    let mut table = [0; 2048];
    let mut n = 0;
    while n < 2048 {
        let (tag, i) = (n >> 7, n & 127);
        let field = (i >> 1) & 7 | (i & 1) << 3;
        table[n] = REG_IDS[tag << 1 | i >> 6][field];
        n += 1;
    }
    table
};""",
"""/// `REG_IDS` by size tag and a field in the low three bits of ModRM.rm or
/// the opcode, shifted up by one, with the REX byte's presence and B bits
/// in place: `tag << 7 | rex & 0x41 | (field & 7) << 1`. The size tag of
/// the x87 registers gives ST(i) of ModRM.rm, for the x87 register heads.
const LOW_FIELDS: &[u16; 2048] = &{
    let mut table = [0; 2048];
    let mut n = 0;
    while n < 2048 {
        let (tag, i) = (n >> 7, n & 127);
        let field = (i >> 1) & 7 | (i & 1) << 3;
        table[n] = REG_IDS[tag << 1 | i >> 6][field];
        if tag == X87_TAG {
            table[n] = Register::ST0.0 + (field & 7) as u16;
        }
        n += 1;
    }
    table
};"""),
]
