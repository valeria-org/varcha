//! Compare legacy, VEX and EVEX 0F3A forms against the independent Rust fork.
mod map_check;
use map_check::{Census, Comparison, fixtures};

fn sweep(check: &mut Comparison) -> Census {
    let mut census = Census::default();
    for mode in [64, 32, 16] {
        let mut visit = |b: &[u8]| check.case(&mut census, mode, b, false);
        for op in 0..=255 {
            for mr in [0x53, 0xd3, 0xc0] {
                for pre in [0x66, 0xf2, 0xf3, 0] {
                    let bytes = [pre, 15, 0x3a, op, mr, 0x82, 0xa5];
                    visit(&bytes[usize::from(pre == 0)..]);
                }
                // Vary W, mandatory prefixes, vvvv (including the high bit
                // ignored outside long mode), memory, SAE, writemasks and LL.
                for pp in 0..=3 {
                    for w in [0, 128] {
                        for src in [0x48, 0x78, 0x38, 0x20] {
                            let x = pp | w | src;
                            for l in [0, 4] {
                                for ex in [0xe3, 0xc3, 0x63] {
                                    if mode != 64 && ex < 0xc0 {
                                        continue;
                                    }
                                    visit(&[0xc4, ex, x | l, op, mr, 0x82, 0xa5]);
                                }
                            }
                            for ll in [0, 32, 64, 96] {
                                for dec in [0, 3, 0x83, 0x10, 0x13, 0x93] {
                                    for ex in [0xf3, 0xd3, 0xe3, 0xc3, 0x13, 0x23, 0x83, 0xb3] {
                                        if mode != 64 && ex < 0xc0 {
                                            continue;
                                        }
                                        visit(&[0x62, ex, x | 4, ll | 8 | dec, op, mr, 0x82, 0xa5]);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    census
}

fn main() {
    let mut check = Comparison::new(1 << 31);
    let info = fixtures(&mut check, true);
    let decoder = fixtures(&mut check, false);
    let sweep = sweep(&mut check);
    for (name, census, expected) in [
        ("InstructionInfo", info, (12_473, 971, 382)),
        ("DecoderTest", decoder, (6_544, 6_448, 382)),
        ("map3a sweep", sweep, (9_790_464, 143_587, 374)),
    ] {
        println!(
            "{name} matched {} accepted out of {} inputs, {} forms",
            census.accepted,
            census.candidates,
            census.forms.len()
        );
        assert_eq!(
            (census.candidates, census.accepted, census.forms.len()),
            expected
        );
    }
    println!("{} iced codes", check.supported.len());
    assert_eq!(check.supported.len(), 382);
}
