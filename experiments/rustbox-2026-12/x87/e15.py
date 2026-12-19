EDITS = [
("""    assert!(matches!(f.slots, [forms::Slot::Empty; 3]) && f.subop == 0);""",
"""    use forms::Slot::Empty;
    assert!(matches!(f.slots, [Empty, Empty, Empty]) && f.subop == 0);"""),
]
