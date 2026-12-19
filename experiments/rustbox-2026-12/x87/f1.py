EDITS = [
("""                let plain = |h: Head, rex: u8, mr: u8, len: usize| Plain {
                    modifiers: h.modifiers,
                    code: h.code,
                    len,
                    offset: usize::from(h.offset),
                    flow: h.flow,
                    layout: h.layout,
                    rex: u64::from(rex),
                    mr: u64::from(mr),
                };
                if let Some(f) = index::plain_record(p, w.bytes(), plain)? {""",
"""                if let Some(f) = index::plain_record(p, w.bytes(), |h, rex, mr, len| Plain {
                    modifiers: h.modifiers,
                    code: h.code,
                    len,
                    offset: usize::from(h.offset),
                    flow: h.flow,
                    layout: h.layout,
                    rex: u64::from(rex),
                    mr: u64::from(mr),
                })? {"""),
("""/// The x87 heads that the inline readers leave to the out-of-line ones:
/// WAIT in every mode, and an escape in a complete long-mode window, which
/// the record cursor reads after the plain head.""",
"""/// The x87 heads that the inline readers leave to the out-of-line ones:
/// WAIT in every mode, and an escape in a complete long-mode window. In
/// the inline heads, both measured the gate streams' loops slower (see
/// benchmarks/inst/X87.md)."""),
]
