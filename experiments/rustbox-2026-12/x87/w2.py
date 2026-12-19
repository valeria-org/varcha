EDITS = [
("""    if matches!(op, 0xd8..=0xdf) {
        return x87_form(code).name;
    }""",
"""    if matches!(op, 0x9b | 0xd8..=0xdf) {
        return x87_form(code).name;
    }"""),
("""        let slots = if matches!(op, 0xd8..=0xdf) {
            x87_form(self.code).slots""",
"""        let slots = if matches!(op, 0x9b | 0xd8..=0xdf) {
            x87_form(self.code).slots"""),
("""/// The form of a validated x87 head's form ID, whose slots and name its""",
"""/// The x87 heads that the inline readers leave to the out-of-line ones:
/// WAIT in every mode, and an escape in a complete long-mode window, which
/// the record cursor reads after the plain head.
#[inline]
pub(super) fn apart(p: &Profile, bytes: &[u8]) -> Option<Head> {
    if bytes.first() == Some(&0x9b) {
        return index::legacy::wait(p);
    }
    match bytes.first_chunk() {
        Some(w) if p.mode == 64 => index::x87_record(p, w, |h, _, _, _| h),
        _ => None,
    }
}

/// The form of a validated x87 head's form ID, whose slots and name its"""),
("""    ) -> Result<CompactInstruction<'a>> {
        if let Some(h) = self.prefixed(bytes, final_input)? {
            return Ok(h.bind(&self.profile, bytes, ip));
        }
        if let Some(view) = self.deferred(bytes, ip) {
            return Ok(view);
        }
        self.replay(bytes, ip, final_input)
    }""",
"""    ) -> Result<CompactInstruction<'a>> {
        if let Some(h) = apart(&self.profile, bytes) {
            return Ok(h.bind(&self.profile, bytes, ip));
        }
        if let Some(h) = self.prefixed(bytes, final_input)? {
            return Ok(h.bind(&self.profile, bytes, ip));
        }
        if let Some(view) = self.deferred(bytes, ip) {
            return Ok(view);
        }
        self.replay(bytes, ip, final_input)
    }"""),
("""    ) -> Result<Summary> {
        if let Some(h) = self.prefixed(bytes, final_input)? {
            return Ok(h.summary(&self.profile, ip, position));
        }
        if let Some(view) = self.deferred(bytes, ip) {
            return Ok(view.summary(position));
        }""",
"""    ) -> Result<Summary> {
        if let Some(h) = apart(&self.profile, bytes) {
            return Ok(h.summary(&self.profile, ip, position));
        }
        if let Some(h) = self.prefixed(bytes, final_input)? {
            return Ok(h.summary(&self.profile, ip, position));
        }
        if let Some(view) = self.deferred(bytes, ip) {
            return Ok(view.summary(position));
        }"""),
("""    #[inline(never)]
    fn other_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Inst> {
        let p = &self.profile;
        if let Some(w) = bytes.first_chunk() {""",
"""    #[inline(never)]
    fn other_inst(&self, bytes: &[u8], ip: u64, final_input: bool) -> Result<Inst> {
        let p = &self.profile;
        if bytes.first() == Some(&0x9b)
            && let Some(h) = index::legacy::wait(p)
        {
            return Ok(h.inst(p, bytes, ip));
        }
        if let Some(w) = bytes.first_chunk() {"""),
]
