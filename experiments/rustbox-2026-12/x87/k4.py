EDITS = [
("""        let e = CACHE[n];
        if let Some(layout) = e.layout {
            let op = e.key & 0x3ff;
            let g = (e.key >> 10) as u8;
            // A bare NOP keeps its implicit width in both modes.
            if op >= 0x200 || n == LEGACY_NOP {""",
"""        let e = CACHE[n];
        // The x87 members, which `head` never reads: it takes the x87
        // escapes apart.
        if let Some(layout) = e.layout
            && !matches!(e.key & 0x3ff, 0xd8..=0xdf)
        {
            let op = e.key & 0x3ff;
            let g = (e.key >> 10) as u8;
            // A bare NOP keeps its implicit width in both modes.
            if op >= 0x200 || n == LEGACY_NOP {"""),
("""        0xd8..=0xdf if FULL => return x87_head(p, w, at, byte, os, modifiers),""",
"""        0xd8..=0xdf if FULL => return x87_head(p, w, at, byte, os, modifiers),
        // The long-mode x87 members are not the legacy heads.
        0xd8..=0xdf => return Ok(None),"""),
]
