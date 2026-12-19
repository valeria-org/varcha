EDITS = [
("""            Plan::Plain { offset, layout, .. } => (
                plain_prefixes(forms::key(self.code), offset),
                offset,
                layout.modrm(),
            ),""",
"""            Plan::Plain { offset, layout, .. } => (
                plain_prefixes(forms::key(self.code), offset),
                offset,
                // An x87 head without operands has ModRM all the same.
                layout.modrm() || matches!(forms::key(self.code), 0xd8..=0xdf),
            ),"""),
("""        let mr = if layout.modrm() {
            c.fields.modrm = Some(c.pos as u8);
            c.byte()?
        } else {
            0
        };
        let next_ip = self.ip.wrapping_add(self.len() as u64);""",
"""        // An x87 head without operands has ModRM all the same.
        let mr = if layout.modrm() || matches!(op, 0xd8..=0xdf) {
            c.fields.modrm = Some(c.pos as u8);
            c.byte()?
        } else {
            0
        };
        let next_ip = self.ip.wrapping_add(self.len() as u64);"""),
]
