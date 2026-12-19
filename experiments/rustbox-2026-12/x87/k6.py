EDITS = [
("""                            let want = recognize::<_, true, false>(&p, Window::full(&w, true), key);""",
"""                            let mut want =
                                recognize::<_, true, false>(&p, Window::full(&w, true), key);
                            // An x87 register form, which `recognize` leaves:
                            // the stack forms' heads, as the x87 heads apart
                            // read them.
                            let at = usize::from(w[0] & 0xf0 == 0x40);
                            if !escape && w[at] & 0xf8 == 0xd8 && w[at + 1] >= 0xc0 {
                                assert_eq!(want, Ok(None));
                                let rex = if at == 1 { w[0] } else { 0 };
                                let x = u64::from_le_bytes(*w[at..].first_chunk().unwrap());
                                let n = usize::from(w[at] & 7) << 3 | usize::from(w[at + 1] >> 3 & 7);
                                want = Ok(X87_REGISTERS[n]
                                    .layout
                                    .and_then(|_| legacy::x87_long(&DEFAULT, &w, rex, at, x))
                                    .map(|(h, _)| key(h, rex, w[at + 1])));
                            }"""),
]
