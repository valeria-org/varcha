EDITS = [
("""    if matches!(op, 0x40 | 0x48 | 0x98 | 0x99) {
        // Legacy INC and DEC, and the accumulator sign extensions.""",
"""    if matches!(op, 0xd8..=0xdf) {
        return x87_form(code).name;
    }
    if matches!(op, 0x40 | 0x48 | 0x98 | 0x99) {
        // Legacy INC and DEC, and the accumulator sign extensions."""),
("""/// The extension bits of an address's index and base fields, 0 or 8.
#[derive(Clone, Copy)]
struct Fields64 {""",
"""/// The form of a validated x87 head's form ID, whose slots and name its
/// plain layout does not give. A stack register's form reads the same for
/// every ST(i), so that the form ID's ModRM.rm, zero there, selects it.
fn x87_form(code: u32) -> forms::Form {
    let op = forms::key(code);
    let g = ((code >> 10) & 15) as u8;
    let size = forms::from_size_tag(((code >> 14) & 15) as u8);
    x87::form(op, g, size, ((code >> 27) & 7) as u8).expect("validated x87 head")
}

/// The extension bits of an address's index and base fields, 0 or 8.
#[derive(Clone, Copy)]
struct Fields64 {"""),
("""        let next_ip = self.ip.wrapping_add(self.len() as u64);
        for (out, slot) in operands.iter_mut().zip(layout.slots(size)) {
            *out = match slot {
                Slot::Empty => break,""",
"""        let next_ip = self.ip.wrapping_add(self.len() as u64);
        // An x87 head's layout reads its packed record; its form gives the
        // operands.
        let slots = if matches!(op, 0xd8..=0xdf) {
            x87_form(self.code).slots
        } else {
            layout.slots(size)
        };
        for (out, slot) in operands.iter_mut().zip(slots) {
            *out = match slot {
                Slot::Empty => break,
                Slot::Stack => Register::st(mr & 7)?.operand(),"""),
]
