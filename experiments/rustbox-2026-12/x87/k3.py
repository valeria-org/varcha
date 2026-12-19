EDITS = [
("""    let mut op = 0xd8;
    while op < 0xe0 {
        assert!(CACHE[op].key == 0 && CACHE[op].layout.is_none());
        let mut i = 0;""",
"""    // The x87 escapes' groups measure the register forms with their memory
    // member's length; here every member is set apart.
    let mut op = 0xd8;
    while op < 0xe0 {
        let mut i = 0;"""),
("""            if valid {
                t[op << 6 | i] = 1 | MODRM | PLAIN;
            }
            i += 1;""",
"""            t[op << 6 | i] = if valid { 1 | MODRM | PLAIN } else { 0 };
            i += 1;"""),
]
