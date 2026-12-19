EDITS = [
("""        if p.mode == 64
            && let Some(w) = bytes.first_chunk()
            && w[0] == 0x66
            && let Some((h, rex, mr)) = index::opsize_full(p, w)
        {
            return Ok(h.fill::<true>(p, w, ip, rex, mr));
        }
        self.other_inst_rest(bytes, ip, final_input)""",
"""        if p.mode == 64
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
        self.other_inst_rest(bytes, ip, final_input)"""),
]
