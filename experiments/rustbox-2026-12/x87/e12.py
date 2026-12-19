EDITS = [
("""impl index::lengths::Heads for LegacyHeads<'_> {
    #[inline(always)]
    fn len(&self, w: &[u8; 16]) -> usize {
        match index::legacy::recognize_with(self.0, Window::full(w, true), |h| usize::from(h.len)) {
            Ok(Some(len)) => len,
            _ => 0,
        }
    }
}""",
"""impl index::lengths::Heads for LegacyHeads<'_> {
    #[inline(always)]
    fn len(&self, w: &[u8; 16]) -> usize {
        match index::legacy::recognize_with(self.0, Window::full(w, true), |h| usize::from(h.len)) {
            Ok(Some(len)) => len,
            _ => 0,
        }
    }
    /// The plain legacy reader costs about as much as the summary reader,
    /// so that the chains are faster on short instructions as well.
    fn short_dense(&self) -> bool {
        false
    }
}"""),
]
