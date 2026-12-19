EDITS = [
("""                if vector_lead(w.bytes()) {
                    if let Some(h) = self.vector(w.bytes()) {
                        return Ok((h.fill(w.bytes(), ip), h.len()));
                    }
                    if let Some(h) = self.maps(w.bytes()) {
                        return Ok((h.fill(w.bytes(), ip), h.len()));
                    }
                }""",
"""                if vector_lead(w.bytes()) {
                    if let Some(h) = self.vector(w.bytes()) {
                        return Ok((h.fill(w.bytes(), ip), h.len()));
                    }
                    if let Some(h) = self.maps(w.bytes()) {
                        return Ok((h.fill(w.bytes(), ip), h.len()));
                    }
                } else if let Some(found) = self.operand_size_inst(w.bytes(), ip, final_input) {
                    // A lead 66 that starts no vector head.
                    return Ok(found);
                }"""),
("""    /// A map 0F vector head in a complete long-mode window.""",
"""    /// A long-mode head with a lead 66 that starts no vector head in a
    /// complete window: alignment padding or a plain head with an
    /// operand-size override, as `other_inst` reads them, without its other
    /// readers. Out of line, as they are.
    #[inline(never)]
    fn operand_size_inst(&self, w: &[u8; 16], ip: u64, final_input: bool) -> Option<(Inst, usize)> {
        let p = &self.profile;
        debug_assert!(p.mode == 64 && w[0] == 0x66);
        let (h, rex, mr) = if matches!(w[1], 0x66 | 0x2e | 0x0f) {
            index::alignment_full(p, w)?
        } else {
            index::plain66(p, w, final_input).ok().flatten()?
        };
        Some((h.fill::<true>(p, w, ip, rex, mr), usize::from(h.len)))
    }

    /// A map 0F vector head in a complete long-mode window."""),
]
