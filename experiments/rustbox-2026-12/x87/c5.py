EDITS = [
("""            // The x87 escapes, whose entries are misses, apart.
            if raw & 0xf8 == 0xd8
                && let Some((h, len)) = legacy::x87_long(p, w, rex, at, x)
            {
                return Ok(Some(finish(h, rex, mr, len)));
            }
            return Ok(None);""",
"""            // The x87 escapes, whose entries are misses, apart and off the
            // plain heads' path.
            if raw & 0xf8 == 0xd8 {
                core::hint::cold_path();
                if let Some((h, len)) = legacy::x87_long(p, w, rex, at, x) {
                    return Ok(Some(finish(h, rex, mr, len)));
                }
            }
            return Ok(None);"""),
]
