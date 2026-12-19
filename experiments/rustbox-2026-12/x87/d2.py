EDITS = [
("""    fn table(w: &[u8; 16]) -> Option<usize> {
        Some(plain_len(w)).filter(|&len| len != 0)
    }
""",
"""    fn table(w: &[u8; 16]) -> Option<usize> {
        Some(plain_len(w)).filter(|&len| len != 0)
    }

    /// The table's length against `recognize`, or for an x87 escape,
    /// which `recognize` leaves to the general reader, against its head
    /// in `recognize_full`: the table measures the groups valid for every
    /// ModRM.rm and leaves the others to the summary reader.
    fn check(w: &[u8; 16]) -> bool {
        let at = usize::from(w[0] & 0xf0 == 0x40);
        if w[at] & 0xf8 != 0xd8 {
            return table(w) == reference(w);
        }
        let head = super::recognize_full(&crate::DEFAULT, w, |_, _, _, len| len).unwrap();
        assert!(head.is_some() || table(w).is_none(), "{w:02x?}");
        table(w).is_none() || table(w) == head
    }
"""),
("""                        w[at + 2] = sib;
                        assert_eq!(table(&w), reference(&w), "{w:02x?}");""",
"""                        w[at + 2] = sib;
                        assert!(check(&w), "{w:02x?}");"""),
("""            if x & 3 == 0 {
                w[0] = 0x40 | (w[0] & 15);
            }
            assert_eq!(table(&w), reference(&w), "{w:02x?}");""",
"""            if x & 3 == 0 {
                w[0] = 0x40 | (w[0] & 15);
            }
            assert!(check(&w), "{w:02x?}");"""),
]
