EDITS = [
("""    let width = |os| Width::new(x87_size(op, g, os), Layout::Rm);
    Entry {
        key: forms::form_key(op, g) as u16,
        widths: if memory {
            [width(false), width(false), width(true)]
        } else {""",
"""    let (long, short) = (
        Width::new(x87_size(op, g, false), Layout::Rm),
        Width::new(x87_size(op, g, true), Layout::Rm),
    );
    Entry {
        key: forms::form_key(op, g) as u16,
        widths: if memory {
            [long, long, short]
        } else {"""),
]
