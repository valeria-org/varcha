//! x86 relocation decodes through packed records and skips effects, which
//! layout never reads. Check that this changes nothing observable except the
//! effects of the scratch statements, in every mode: `decode_in` still
//! returns complete records, and `relocate` and `relocate_owned` produce the
//! same bytes, mappings and failures as `decode_in` followed by `assemble`.
#![cfg(all(feature = "x86", feature = "relocate", feature = "alloc"))]
use varcha::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// A stream of available instructions from random bytes. Relative targets
/// lie outside the block or on an instruction start already emitted, as
/// layout requires.
fn stream(p: Profile, ip: u64, count: usize, r: &mut Rng) -> Vec<u8> {
    let top = if p.mode == 64 {
        u64::MAX
    } else {
        (1u64 << p.mode) - 1
    };
    let span = (count * 3 + 15) as u64;
    let mut out = Vec::new();
    let mut starts = Vec::new();
    while out.len() < count * 3 {
        let mut b = [0u8; 15];
        for x in &mut b {
            *x = r.next() as u8;
        }
        // Bias towards relative and common forms.
        if r.next().is_multiple_of(3) {
            b[0] = [0xe8, 0xe9, 0xeb, 0x74, 0x0f, 0xe3, 0xe2, 0x8b, 0x48][(r.next() % 9) as usize];
        }
        let here = p.next_ip(ip, out.len() as u64);
        let Ok((i, _)) = x86::decode(p, &b, here, State::default(), true) else {
            continue;
        };
        let fits = i.operands.iter().all(|o| match *o {
            Operand::Target(t) => {
                let offset = t.wrapping_sub(ip) & top;
                offset >= span || starts.contains(&offset)
            }
            _ => true,
        });
        if i.available && fits {
            starts.push(out.len() as u64);
            out.extend_from_slice(i.bytes);
        }
    }
    out
}

#[test]
fn relocation_matches_decode_then_assemble() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let mut checked = 0;
    for mode in [16u32, 32, 64] {
        let mut p = x86::DEFAULT;
        p.mode = mode;
        let top = if mode == 64 {
            u64::MAX
        } else {
            (1u64 << mode) - 1
        };
        for round in 0..24 {
            let ip = match round % 4 {
                0 => 0x1000,
                1 => top - 0x400,
                2 => r.next() & top,
                _ => 0,
            };
            let base = match round % 3 {
                0 => ip,
                1 => p.next_ip(ip, 0x10_0000 & top),
                _ => r.next() & top,
            };
            let bytes = stream(p, ip, 300, &mut r);
            // Every prefix length exercises truncation at each boundary.
            for cut in [bytes.len(), bytes.len().saturating_sub(1), bytes.len() / 2] {
                let code = CodeBlock {
                    profile: p,
                    bytes: &bytes[..cut],
                    ip,
                    base,
                };
                check(code, &bytes[..cut]);
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 216);
}

fn check(code: CodeBlock<'_>, bytes: &[u8]) {
    let n = bytes.len() + 1;
    let cap = bytes.len() * 4 + 64;
    // Reference: complete records, then the checked assembler.
    let mut full = vec![Statement::Data(&[]); n];
    let mut map_a = vec![Mapping::default(); n];
    let mut out_a = vec![0xccu8; cap];
    let reference = code.decode_in(&mut full).and_then(|block| {
        let count = block.statements.len();
        // decode_in keeps the effects of the full decoder.
        let mut at = 0;
        let mut ip = code.ip;
        for s in block.statements {
            let Statement::Instruction(i) = s else {
                panic!()
            };
            let (d, _) =
                x86::decode(code.profile, &bytes[at..], ip, State::default(), true).unwrap();
            assert_eq!(i.effects, d.effects);
            at += d.bytes.len();
            ip = code.profile.next_ip(ip, d.bytes.len() as u64);
        }
        assemble(&[block], &mut map_a, &mut out_a).map(|bytes| Relocated {
            bytes,
            instructions: count,
        })
    });
    let mut slots = vec![Statement::Data(&[]); n];
    let mut map_b = vec![Mapping::default(); n];
    let mut out_b = vec![0xccu8; cap];
    let result = relocate(code, &mut slots, &mut map_b, &mut out_b);
    assert_eq!(
        result, reference,
        "{:?} ip {:#x}",
        code.profile.mode, code.ip
    );
    // Relocation builds each map entry as it decodes the instruction, so a
    // failure in decoding leaves the map unspecified, as for any failure
    // but Capacity. Layout's own failures leave the same map either way.
    if !matches!(
        result,
        Err(Failure {
            reason: Error::Truncated,
            ..
        })
    ) {
        assert!(map_a == map_b);
    }
    assert_eq!(out_a, out_b);
    if let Ok(r) = result {
        for (a, b) in slots[..r.instructions].iter().zip(&full) {
            let (Statement::Instruction(a), Statement::Instruction(b)) = (a, b) else {
                panic!()
            };
            assert_eq!(a.effects, Effects::default());
            assert_eq!(
                Instruction {
                    effects: b.effects,
                    ..*a
                },
                *b
            );
        }
        let (owned, owned_map) = relocate_owned(&[code]).unwrap();
        assert_eq!(owned, out_b[..r.bytes]);
        assert!(owned_map[..] == map_b[..owned_map.len()]);
    } else {
        assert_eq!(relocate_owned(&[code]).map(|_| ()), reference.map(|_| ()));
    }
}
