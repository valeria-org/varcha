EDITS = [
("""    // Records outside the plain and vector heads, which `decode_inst_len`
    // reads in its own frame: the same readers as `decode` and `extended`,
    // each filling the record directly. Only the general reader's result
    // is packed afterwards.
    #[inline(never)]
    fn other_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Inst> {
        let p = &self.profile;
        if bytes.first() == Some(&0x9b)""",
"""    // Records outside the plain and vector heads, which `decode_inst_len`
    // reads in its own frame. A plain head with a lead 66 in a complete
    // long-mode window, the most frequent of them, is read here in a small
    // frame; the others in `other_inst_rest`.
    #[inline(never)]
    fn other_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Inst> {
        let p = &self.profile;
        if p.mode == 64
            && let Some(w) = bytes.first_chunk()
            && w[0] == 0x66
            && let Some((h, rex, mr)) = index::opsize_full(p, w)
        {
            return Ok(h.fill::<true>(p, w, ip, rex, mr));
        }
        self.other_inst_rest(bytes, ip, final_input)
    }

    // The other records of `other_inst`: the same readers as `decode` and
    // `extended`, each filling the record directly. Only the general
    // reader's result is packed afterwards.
    #[inline(never)]
    fn other_inst_rest(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Inst> {
        let p = &self.profile;
        if bytes.first() == Some(&0x9b)"""),
]
