EDITS = [
("""                            let want = recognize::<_, true, false>(&p, Window::full(&w, true), key);""",
"""                            let mut want =
                                recognize::<_, true, false>(&p, Window::full(&w, true), key);
                            // A lead 66 that starts no vector head: the
                            // operand-size heads, as `recognize` reads them with
                            // the override, and alignment padding.
                            if w[0] == 0x66 && !super::vector_lead(&w) {
                                assert_eq!(want, Ok(None));
                                want = Ok(if matches!(w[1], 0x66 | 0x2e | 0x0f) {
                                    alignment_full(&p, &w).map(|(h, rex, mr)| key(h, rex, mr))
                                } else {
                                    recognize::<_, true, true>(&p, Window::full(&w, true), key)
                                        .unwrap()
                                });
                            }"""),
]
