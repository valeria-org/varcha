EDITS = [
("""            if p.mode == 64 {
                if let Some(f) = index::plain_record(p, w.bytes(), |h, rex, mr, len| Plain {
                    modifiers: h.modifiers,
                    code: h.code,
                    len,
                    offset: usize::from(h.offset),
                    flow: h.flow,
                    layout: h.layout,
                    rex: u64::from(rex),
                    mr: u64::from(mr),
                })? {""",
"""            if p.mode == 64 {
                let plain = |h: Head, rex: u8, mr: u8, len: usize| Plain {
                    modifiers: h.modifiers,
                    code: h.code,
                    len,
                    offset: usize::from(h.offset),
                    flow: h.flow,
                    layout: h.layout,
                    rex: u64::from(rex),
                    mr: u64::from(mr),
                };
                // An x87 head, which the plain head leaves, shares its fill.
                if let Some(f) = index::plain_record(p, w.bytes(), plain)?
                    .or_else(|| index::x87_record(p, w.bytes(), plain))
                {"""),
]
