EDITS = [
("""    /// Out of line, for the first chain's steps alone.
    #[inline(never)]
    fn len_alone(&self, w: &[u8; 16]) -> usize {
        self.len(w)
    }
}""",
"""    /// Out of line, for the first chain's steps alone.
    #[inline(never)]
    fn len_alone(&self, w: &[u8; 16]) -> usize {
        self.len(w)
    }
    /// Whether instructions shorter than two and a half bytes on average
    /// leave an input to the summary reader: true for a head reader that
    /// costs little beside the chains' steps.
    fn short_dense(&self) -> bool {
        true
    }
}"""),
("""                dense = misses * 8 > count || span * 2 < count * 5;""",
"""                dense = misses * 8 > count || head.short_dense() && span * 2 < count * 5;"""),
("""            dense = misses * 8 > k - first || oa * 2 < (k - first) * 5;""",
"""            dense =
                misses * 8 > k - first || head.short_dense() && oa * 2 < (k - first) * 5;"""),
]
