EDITS = [
("""/// does not read with this table. One cache line per opcode.
const HEADS: &[u8; 32768] = &{""",
"""/// does not read with this table. One cache line per opcode. The x87
/// escapes, whose cache entries are misses, have the length of a ModRM
/// head where their group is valid for every ModRM.rm, as their heads in
/// `recognize_full` and the summary reader measure them.
const HEADS: &[u8; 32768] = &{"""),
("""    // A lead 66 reads as its own opcode and must find no head.
    let mut i = 0;
    while i < 64 {
        assert!(t[0x66 << 6 | i] == 0);
        i += 1;
    }
    t
};""",
"""    // A lead 66 reads as its own opcode and must find no head.
    let mut i = 0;
    while i < 64 {
        assert!(t[0x66 << 6 | i] == 0);
        i += 1;
    }
    let mut op = 0xd8;
    while op < 0xe0 {
        assert!(CACHE[op].key == 0 && CACHE[op].layout.is_none());
        let mut i = 0;
        while i < 64 {
            let top = i & 31;
            // ModRM.reg, and the register forms' groups above 7.
            let g = (top & 7) as u8 | if top >= 24 { 8 } else { 0 };
            let size = x87::size(32, op as u16, g, false);
            let mut valid = true;
            let mut rm = 0;
            while rm < 8 {
                valid &= x87::form(op as u16, g, size, rm).is_ok()
                    && !x87::historical(op as u16, g, rm);
                rm += 1;
            }
            if valid {
                t[op << 6 | i] = 1 | MODRM | PLAIN;
            }
            i += 1;
        }
        op += 1;
    }
    t
};"""),
]
