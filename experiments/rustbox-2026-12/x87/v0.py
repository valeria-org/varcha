EDITS = [
("""                // An x87 head, which the plain head leaves, shares its fill.
                if let Some(f) = index::plain_record(p, w.bytes(), plain)?
                    .or_else(|| index::x87_record(p, w.bytes(), plain))
                {""",
"""                if let Some(f) = index::plain_record(p, w.bytes(), plain)? {"""),
]
