EDITS = [
("""    /// The length of the vector head in a complete long-mode window, as
    /// `summary_at` reads it, or zero. Out of line, so that the plain heads'
    /// loop keeps its registers.
    #[inline(never)]
    fn vector_len(&self, w: &[u8; 16]) -> usize {
        if let Some(h) = self.vector(w) {
            return h.len();
        }
        match self.maps(w) {
            Some(h) => h.len(),
            None => 0,
        }
    }""",
"""    /// The length of a head the long-mode table leaves in a complete
    /// window, as `summary_at` reads it, or zero: a vector head, alignment
    /// padding, a plain head with an operand-size override or an x87 head
    /// apart. Out of line, so that the plain heads' loop keeps its
    /// registers.
    #[inline(never)]
    fn apart_len(&self, w: &[u8; 16]) -> usize {
        let p = &self.profile;
        if vector_lead(w) {
            if let Some(h) = self.vector(w) {
                return h.len();
            }
            if let Some(h) = self.maps(w) {
                return h.len();
            }
        } else if matches!(w[1], 0x66 | 0x2e | 0x0f) {
            // A lead 66 that starts no vector head.
            if let Some((h, _, _)) = index::alignment_full(p, w) {
                return usize::from(h.len);
            }
        } else if let Ok(Some((h, _, _))) = index::plain66(p, w, true) {
            return usize::from(h.len);
        }
        index::x87_record(p, w, |_, _, _, len| len).unwrap_or(0)
    }"""),
("""        match index::lengths::long_head(w) {
            0 if vector_lead(w) => self.0.vector_len(w),
            len => len,
        }""",
"""        match index::lengths::long_head(w) {
            0 => self.0.apart_len(w),
            len => len,
        }"""),
]
