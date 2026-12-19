EDITS = [
("""        let head = super::recognize_full(&crate::DEFAULT, w, |_, _, _, len| len).unwrap();""",
"""        let head = super::x87_record(&crate::DEFAULT, w, |_, _, _, len| len);"""),
("""    /// The table's length against `recognize`, or for an x87 escape,
    /// which `recognize` leaves to the general reader, against its head
    /// in `recognize_full`: the table measures the groups valid for every
    /// ModRM.rm and leaves the others to the summary reader.""",
"""    /// The table's length against `recognize`, or for an x87 escape,
    /// which `recognize` leaves to the general reader, against its head
    /// (`x87_record`): the table measures the groups valid for every
    /// ModRM.rm and leaves the others to the summary reader."""),
]
