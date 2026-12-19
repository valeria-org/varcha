EDITS = [
("""                for op in 0xd8..=0xdf {
                    for mr in 0..=255u8 {""",
"""                for op in (0xd8..=0xdf).chain([0x9b]) {
                    for mr in 0..=255u8 {"""),
("""                            let head = if mode == 64 {
                                super::plain_full(&p, &bytes, true).map(|h| h.map(|h| h.code))
                            } else {""",
"""                            let head = if op == 0x9b {
                                Ok(super::super::apart(&p, &bytes).map(|h| h.code))
                            } else if mode == 64 {
                                let w = bytes.first_chunk().unwrap();
                                Ok(super::x87_record(&p, w, |h, _, _, _| h.code))
                            } else {"""),
("""                            let long = prefix.iter().all(|b| b & 0xf0 == 0x40)
                                && !(prefix.iter().any(|b| b & 1 != 0) && op == 0xdf && mr == 0xe0);""",
"""                            let long = prefix.iter().all(|b| b & 0xf0 == 0x40)
                                && !(prefix.iter().any(|b| b & 1 != 0) && op == 0xdf && mr == 0xe0);
                            // WAIT, read apart without prefixes.
                            let wait = op != 0x9b || prefix.is_empty();"""),
("""                                && (mode != 64 || long)
                            {""",
"""                                && (mode != 64 || long)
                                && wait
                            {"""),
]
