EDITS = [
("""                            let want = recognize::<_, true, false>(&p, Window::full(&w, true), key);""",
"""                            let mut want =
                                recognize::<_, true, false>(&p, Window::full(&w, true), key);
                            // The x87 escapes, which `recognize` leaves to the
                            // general reader: their own head.
                            let at = usize::from(w[0] & 0xf0 == 0x40);
                            if !escape && w[at] & 0xf8 == 0xd8 {
                                assert_eq!(want, Ok(None));
                                let rex = if at == 1 { w[0] } else { 0 };
                                let x = u64::from_le_bytes(*w[at..].first_chunk().unwrap());
                                want = Ok(legacy::x87_long(&p, &w, rex, at, x)
                                    .map(|(h, _)| key(h, rex, (x >> 8) as u8)));
                            }"""),
]
