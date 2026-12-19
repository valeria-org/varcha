EDITS = [
("""        return escaped(p, w, rex, usize::from(wide), at + 1, x >> 8, finish);
    }""",
"""        return escaped(p, w, rex, usize::from(wide), at + 1, x >> 8, finish);
    }
    if X87 && x as u8 & 0xf8 == 0xd8 {
        // The x87 escapes, whose entries are misses, as the 0F escape.
        core::hint::cold_path();
        return x87_full(p, w, rex, at, x, finish);
    }"""),
]
