p = 'backends/x86/src/read/compact.rs'
s = open(p, 'rb').read().decode().replace('\r\n', '\n')
def rep(old, new):
    global s
    assert s.count(old) == 1, old[:60]
    s = s.replace(old, new)
rep('''        if let Some(h) = index::plain_full(p, bytes, final_input)? {
            return Ok(h.summary(p, ip, position));
        }
        let mut error = Error::Invalid;
        self.long_brief(bytes, ip, position, final_input, &mut error)
            .summary(ip, position, error)
    }
''', '''        if let Some(w) = bytes.first_chunk() {
            let (len, rest) = self.long_plain(w);
            if len != 0 {
                return Ok(Summary {
                    position,
                    ip,
                    len,
                    advance: len as u64,
                    code: rest as u32,
                    flow: crate::inst::flow_from((rest >> 32) as u32),
                    available: (rest >> 40) & 1 != 0,
                });
            }
        }
        let mut error = Error::Invalid;
        self.long_brief(bytes, ip, position, final_input, &mut error)
            .summary(ip, position, error)
    }

    /// The summary fields of a plain head in a complete long-mode window:
    /// the length, or zero for any other head, and the form ID, flow and
    /// availability in one word.
    #[inline(never)]
    fn long_plain(&self, w: &[u8; 16]) -> (usize, u64) {
        let p = &self.profile;
        match index::plain_with(p, Window::full(w, true), |h, _, _| h) {
            Ok(Some(h)) => (
                usize::from(h.len),
                u64::from(h.code) | (h.flow as u64) << 32 | u64::from(h.available(p)) << 40,
            ),
            _ => (0, 0),
        }
    }
''')
open(p, 'wb').write(s.replace('\n', '\r\n').encode())
print('ok')
