EDITS = [
("""    #[inline(never)]
    fn exact_len(&self, bytes: &[u8], final_input: bool) -> Result<usize> {
        Ok(self.summary_at(bytes, 0, 0, final_input)?.len)
    }""",
"""    #[inline(never)]
    fn exact_len(&self, bytes: &[u8], final_input: bool) -> Result<usize> {
        let p = &self.profile;
        // In a complete long-mode window, the heads the long-mode table
        // leaves that `summary_at` reads apart, without its inline heads
        // and out-of-line calls: alignment padding, the heads with an
        // operand-size override and the x87 heads apart. `plain66` finds no
        // head with 66 0F, which the vector heads read first there.
        if p.mode == 64
            && let Some(w) = bytes.first_chunk()
        {
            if w[0] == 0x66 && matches!(w[1], 0x66 | 0x2e | 0x0f) || w[0] == 0x2e {
                if let Some((h, _, _)) = index::alignment_full(p, w) {
                    return Ok(usize::from(h.len));
                }
            } else if let Ok(Some((h, _, _))) = index::plain66(p, w, final_input) {
                return Ok(usize::from(h.len));
            }
            if let Some(len) = index::x87_record(p, w, |_, _, _, len| len) {
                return Ok(len);
            }
        }
        Ok(self.summary_at(bytes, 0, 0, final_input)?.len)
    }"""),
]
