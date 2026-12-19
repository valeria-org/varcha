EDITS = [
("""            |q| d.exact_len(&bytes[q..], final_input),
            |q, dst| d.run_summaries(bytes, q, final_input, dst),
        )
    }

    /// The length scan for other profiles: one summary per length.""",
"""            |q| d.exact_len(&bytes[q..], final_input),
            |q, dst| d.run_legacy::<MODE>(bytes, q, final_input, dst),
        )
    }

    /// `run_summaries` for the 16- and 32-bit scan, with the mode `MODE`
    /// as a constant: the plain legacy reader's length wherever it finds a
    /// head in a complete window, as `LegacyHeads`, and the summary
    /// reader's elsewhere. Short instructions keep the scan in these runs.
    #[inline(never)]
    fn run_legacy<const MODE: u32>(
        &self,
        bytes: &[u8],
        mut at: usize,
        final_input: bool,
        out: &mut [u8],
    ) -> (usize, Option<Error>) {
        debug_assert_eq!(self.profile.mode, MODE);
        let p = &Profile {
            mode: MODE,
            ..self.profile
        };
        for (k, slot) in out.iter_mut().enumerate() {
            let len = match bytes.get(at..).and_then(|rest| rest.first_chunk()) {
                Some(w) => LegacyHeads(p).len(w),
                None => 0,
            };
            if len != 0 {
                *slot = len as u8;
                at += len;
                continue;
            }
            if at >= bytes.len() {
                return (k, None);
            }
            match self.summary_at(&bytes[at..], 0, at, final_input) {
                Ok(s) => {
                    *slot = s.len as u8;
                    at += s.len;
                }
                Err(e) => return (k, Some(e)),
            }
        }
        (out.len(), None)
    }

    /// The length scan for other profiles: one summary per length."""),
]
