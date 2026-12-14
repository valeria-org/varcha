//! Independent checks for standard EVEX map 0F, including grouped shifts.
mod map_check;
use map_check::{Census, Comparison, fixtures};

fn sweep(check: &mut Comparison) -> Census {
    let mut census = Census::default();
    for mode in [64, 32, 16] {
        for op in 0..=255 {
            for mr in [0x53, 0xd3, 0xd2, 0xd6, 0xc3, 0xcb, 0xdb, 0xe3, 0xf3, 0xfb] {
                if !matches!(op, 0x71..=0x73) && !matches!(mr, 0x53 | 0xd3 | 0xd2 | 0xd6) {
                    continue;
                }
                for pp in 0..=3 {
                    for w in [0, 128] {
                        for src in [0x78, 0x68, 0x48] {
                            for ll in [0, 32, 64, 96] {
                                for dec in [0, 3, 0x83, 0x10, 0x13, 0x93] {
                                    for ext in [0xf1, 0xd1, 0xe1, 0xc1, 0x11, 0x21, 0x81, 0xb1] {
                                        if mode != 64 && ext < 0xc0 {
                                            continue;
                                        }
                                        let bytes = [
                                            0x62,
                                            ext,
                                            w | src | 4 | pp,
                                            ll | 8 | dec,
                                            op,
                                            mr,
                                            0x82,
                                            0x33,
                                        ];
                                        check.case(&mut census, mode, &bytes, false);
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
    let mut check = Comparison::new(0);
    let info = fixtures(&mut check, true);
    let decoder = fixtures(&mut check, false);
    let combinations = sweep(&mut check);
    for (name, census, expected) in [
        ("InstructionInfo", info, (12_473, 1_932, 560)),
        ("DecoderTest", decoder, (12_821, 12_593, 560)),
        ("EVEX 0F sweep", combinations, (9_603_072, 392_944, 560)),
    ] {
        println!(
            "{name} matched {} accepted out of {} inputs, {} forms",
            census.accepted,
            census.candidates,
            census.forms.len()
        );
        assert_eq!(
            (census.candidates, census.accepted, census.forms.len()),
            expected,
            "{name}"
        );
    }
    println!("{} iced codes", check.supported.len());
    assert_eq!(check.supported.len(), 560);
    assert_eq!(check.apx_egpr, 1560);
    println!("{} APX-only EGPR rows checked separately", check.apx_egpr);
}
