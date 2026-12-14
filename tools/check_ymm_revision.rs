//! Keep the old and new x86 backends on the same core ABI. Field types
//! belong to separate crates, so compare every component explicitly.
#![forbid(unsafe_code)]
use varcha_core::{Error, Profile, Target};
use varcha_x86 as x86;

#[cfg(compare_prior)]
fn compare(
    p: Profile,
    bytes: &[u8],
    current: &varcha_core::Result<(varcha_core::Instruction<'_>, x86::Fields)>,
    added: bool,
) {
    let old = prior_x86::decode_fields(p, bytes, 0x401000, true);
    if added {
        assert_eq!(old, Err(reserved(p.mode)));
        return;
    }
    macro_rules! fields {
        ($f:expr) => {
            (
                ($f.prefixes.offset, $f.prefixes.len),
                ($f.opcode.offset, $f.opcode.len),
                $f.modrm,
                $f.sib,
                [$f.displacement, $f.immediate, $f.immediate2]
                    .map(|s| s.map(|t| (t.offset, t.len))),
            )
        };
    }
    assert_eq!(
        old.map(|(i, f)| (i, fields!(f))),
        current.map(|(i, f)| (i, fields!(f))),
        "{p:?} {bytes:02x?}"
    );
}

fn reserved(mode: u32) -> Error {
    if mode == 64 {
        Error::Invalid
    } else {
        Error::Unsupported
    }
}

#[derive(Default, Debug)]
struct Counts {
    added: usize,
    strict_ok: usize,
    strict_err: usize,
    ordinary_ok: usize,
    ordinary_err: usize,
}

impl Counts {
    fn check(&mut self, p: Profile, bytes: &[u8; 15]) {
        let [_, a, b, d, op, mr, ..] = *bytes;
        // W0/66 single-precision and, from LLVM 21's records, W1/NP and
        // W1/66 double-precision sources.
        let added = (a == 0xf5 || p.mode == 64 && a == 0xa5)
            && matches!(b, 0x79 | 0xf8 | 0xf9)
            && d & 0x78 == 0x18
            && matches!(op, 0x6c | 0x6d)
            && mr >= 0xc0;
        let strict = p.with_options(x86::STRICT_ENCODING);
        let ordinary = x86::decode_fields(p, bytes, 0x401000, true);
        let validated = x86::decode_fields(strict, bytes, 0x401000, true);
        #[cfg(compare_prior)]
        {
            compare(p, bytes, &ordinary, added);
            compare(strict, bytes, &validated, false);
        }
        if let Ok((mut i, fields)) = validated {
            self.strict_ok += 1;
            i.profile = p;
            assert_eq!(
                ordinary,
                Ok((i, fields)),
                "strict/default {p:?} {bytes:02x?}"
            );
        } else {
            self.strict_err += 1;
        }
        if added {
            assert_eq!(validated, Err(reserved(p.mode)));
            let item = ordinary.unwrap().0;
            assert!(!item.available);
            assert!(x86::diagnostics(&item, None).unwrap().invalid_operand);
            assert_eq!(x86::width(&item), 256);
            assert_eq!(item.bytes, &bytes[..6]);
            assert_eq!(
                x86::evex_options(&item).unwrap().rounding,
                Some(x86::Rounding::Sae)
            );
            self.added += 1;
        } else if ordinary.is_ok() {
            self.ordinary_ok += 1;
        } else {
            self.ordinary_err += 1;
        }
    }
}

fn main() {
    let mut counts = Counts::default();
    for mode in [16, 32, 64] {
        let p = Profile::new(Target::X86, mode).with_extensions_hi(x86::AVX10 | x86::AVX10_2);
        // F5 and A5 are LLVM's low and high register examples. FD checks
        // P0.B4. In non-long modes A5 instead selects a legacy BOUND.
        for a in [0xf5, 0xa5, 0xfd] {
            for b in 0..=255 {
                for d in 0..=255 {
                    for op in [0x6c, 0x6d] {
                        for mr in [0x0c, 0xf7] {
                            counts.check(p, &[0x62, a, b, d, op, mr, 0x18, 0, 0, 0, 0, 0, 0, 0, 0]);
                        }
                    }
                }
            }
            // Sweep adjacent instructions and addressing forms without
            // repeating the four opcode/ModR/M pairs already checked above.
            for d in [0x18, 0x9f] {
                for op in 0..=255 {
                    for mr in 0..=255 {
                        if matches!(op, 0x6c | 0x6d) && matches!(mr, 0x0c | 0xf7) {
                            continue;
                        }
                        counts.check(p, &[0x62, a, 0x79, d, op, mr, 0x18, 0, 0, 0, 0, 0, 0, 0, 0]);
                    }
                }
            }
        }
    }
    println!("{counts:?}");
    assert_eq!((counts.strict_ok, counts.strict_err), (823_332, 2_715_540));
    assert_eq!(
        (counts.ordinary_ok, counts.ordinary_err, counts.added),
        (824_676, 2_712_804, 1_392)
    );
    if cfg!(compare_prior) {
        println!("7,077,744 prior/current comparisons including 1,392 intentional default changes");
    } else {
        println!("7,077,744 current cases only. Supply --archive for the differential comparison.");
    }
}
