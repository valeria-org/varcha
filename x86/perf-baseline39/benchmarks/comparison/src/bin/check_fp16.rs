//! Compare all recognized standard EVEX map 5 and 6 operations with iced.
mod map_check;
use map_check::{Census, Comparison, fixtures};

fn sweep(check: &mut Comparison) -> Census {
    let mut census = Census::default();
    for mode in [64, 32, 16] {
        for map in [5, 6] {
            for op in 0..=255 {
                // ModRM.mod=1 exercises compressed disp8, D2 can alias
                // the destination and D3 gives a separate third source.
                for mr in [0x53, 0xd3, 0xd2] {
                    for pp in 0..=3 {
                        for w in [0, 128] {
                            for src in [0x78, 0x68, 0x48] {
                                for ll in [0, 32, 64, 96] {
                                    for dec in [0, 3, 0x83, 0x10, 0x13, 0x93] {
                                        for ext in [0xf0, 0xd0, 0xe0, 0xc0, 0x10, 0x20, 0x80, 0xb0]
                                        {
                                            if mode != 64 && ext < 0xc0 {
                                                continue;
                                            }
                                            let bytes = [
                                                0x62,
                                                ext | map,
                                                w | src | 4 | pp,
                                                ll | 8 | dec,
                                                op,
                                                mr,
                                                0x82,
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
    }
    census
}

fn main() {
    let mut check = Comparison::new(3 << 30);
    let info = fixtures(&mut check, true);
    let decoder = fixtures(&mut check, false);
    let combinations = sweep(&mut check);
    for (name, census, expected) in [
        ("InstructionInfo", info, (12_473, 638, 218)),
        ("DecoderTest", decoder, (5_287, 4_960, 218)),
        ("map5/6 sweep", combinations, (14_155_776, 180_988, 218)),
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
    assert_eq!(check.supported.len(), 218);
    assert_eq!(check.apx_egpr, 544);
    println!("{} APX-only EGPR rows checked separately", check.apx_egpr);
}
