EDITS = [
("""        let inst = self.other_inst(bytes, ip, final_input)?;
        Ok((inst, inst.len()))
    }""",
"""        // The record with its length beside it, which the next start
        // reads without waiting on the record's packed word.
        self.other_inst(bytes, ip, final_input)
    }"""),
("""    fn other_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Inst> {
        let p = &self.profile;
        if p.mode == 64
            && let Some(w) = bytes.first_chunk()
            && w[0] == 0x66
            && let Some((h, rex, mr)) = if matches!(w[1], 0x66 | 0x2e | 0x0f) {
                index::alignment_full(p, w)
            } else {
                index::opsize_full(p, w)
            }
        {
            return Ok(h.fill::<true>(p, w, ip, rex, mr));
        }
        self.other_inst_rest(bytes, ip, final_input)
    }""",
"""    fn other_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<(Inst, usize)> {
        let p = &self.profile;
        if p.mode == 64
            && let Some(w) = bytes.first_chunk()
            && w[0] == 0x66
            && let Some((h, rex, mr)) = if matches!(w[1], 0x66 | 0x2e | 0x0f) {
                index::alignment_full(p, w)
            } else {
                index::opsize_full(p, w)
            }
        {
            return Ok((h.fill::<true>(p, w, ip, rex, mr), usize::from(h.len)));
        }
        let inst = self.other_inst_rest(bytes, ip, final_input)?;
        Ok((inst, inst.len()))
    }"""),
]
