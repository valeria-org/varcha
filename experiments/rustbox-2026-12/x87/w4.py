EDITS = [
("""            if valid {
                t[op << 6 | i] = 1 | MODRM | PLAIN;
            }
            i += 1;
        }
        op += 1;
    }
    t
};""",
"""            if valid {
                t[op << 6 | i] = 1 | MODRM | PLAIN;
            }
            i += 1;
        }
        op += 1;
    }
    // WAIT, whose cache entry is a miss too: one byte.
    assert!(CACHE[0x9b].key == 0 && CACHE[0x9b].layout.is_none());
    let mut i = 0;
    while i < 64 {
        t[0x9b << 6 | i] = 1 | PLAIN;
        i += 1;
    }
    t
};"""),
("""        let at = usize::from(w[0] & 0xf0 == 0x40);
        if w[at] & 0xf8 != 0xd8 {
            return table(w) == reference(w);
        }""",
"""        let at = usize::from(w[0] & 0xf0 == 0x40);
        if w[at] == 0x9b {
            // WAIT, which the general reader reads.
            let general = crate::decode(crate::DEFAULT, w, 0, Default::default(), true);
            return table(w) == general.ok().map(|(i, _)| i.bytes.len());
        }
        if w[at] & 0xf8 != 0xd8 {
            return table(w) == reference(w);
        }"""),
("""/// does not read with this table. One cache line per opcode. The x87
/// escapes, whose cache entries are misses, have the length of a ModRM
/// head where their group is valid for every ModRM.rm, as their heads in
/// `recognize_full` and the summary reader measure them.""",
"""/// does not read with this table. One cache line per opcode. The x87
/// escapes, whose cache entries are misses, have the length of a ModRM
/// head where their group is valid for every ModRM.rm, as their heads
/// (`x87_record`) measure them, and WAIT its byte."""),
]
