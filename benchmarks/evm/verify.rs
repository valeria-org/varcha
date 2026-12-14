//! Differential checks before timing. Fixture bytes are data only.
use current::CompactDecoder;
use varcha_core::{Error, Flow, Operand, Profile, State, Summary, Syntax, Target};

fn check(profile: Profile, decoder: &CompactDecoder, data: &[u8], pos: usize, final_input: bool) {
    let state = State { a: 79, b: 113 };
    let ip = (u64::MAX - 4).wrapping_add(pos as u64);
    let expected = archived::decode(profile, data, ip, state, final_input);
    assert_eq!(
        current::decode(profile, data, ip, state, final_input),
        expected
    );
    let compact = decoder.decode(data, ip, final_input);
    let summary = decoder.summary_at(data, ip, pos, final_input);
    let Ok((i, _)) = expected else {
        assert_eq!(compact.unwrap_err(), expected.unwrap_err());
        assert_eq!(summary.unwrap_err(), expected.unwrap_err());
        return;
    };
    let item = compact.unwrap();
    let expanded = item.expand();
    assert_eq!(expanded, i);
    assert_eq!(item.operands(), i.operands);
    assert_eq!(item.effects(), i.effects);
    assert_eq!(item.mnemonic(), i.mnemonic);
    assert_eq!(
        item.payload(),
        match i.operands[0] {
            Operand::Bytes(payload) => Some(payload),
            _ => None,
        }
    );
    let row = Summary::from_instruction(&i, pos);
    assert_eq!(summary.unwrap(), row);
    assert_eq!(item.summary(pos), row);
    assert_eq!(
        decoder.summary(data, ip, final_input).unwrap(),
        Summary { position: 0, ..row }
    );
    let (mut old, mut new) = ([0x31; 33], [0x31; 33]);
    assert_eq!(
        archived::encode(&i, ip, &mut old),
        current::encode(&expanded, ip, &mut new)
    );
    assert_eq!(old, new);
    let (mut a, mut b) = (String::new(), String::new());
    archived::format(&i, Syntax::Default, &mut a).unwrap();
    current::format(&expanded, Syntax::Default, &mut b).unwrap();
    assert_eq!(a, b);
}

pub fn verify(contracts: &[Vec<u8>]) {
    let (mut grid, mut steps) = (0, 0);
    for mode in 0..11 {
        let profile = Profile::new(Target::Evm, mode);
        let decoder = CompactDecoder::new(profile).unwrap();
        for byte in 0..=u8::MAX {
            let mut raw = core::array::from_fn::<_, 34, _>(|n| (n as u8).wrapping_mul(89));
            raw[0] = byte;
            for n in 0..=raw.len() {
                for final_input in [false, true] {
                    check(profile, &decoder, &raw[..n], n, final_input);
                    grid += 1;
                }
            }
            // The Python runner checks these results against pinned external listings.
            let i = decoder.decode(&raw, 0, true).unwrap();
            let effects = i.effects();
            let depth = i.descriptor().map_or(0, |d| d.depth);
            println!(
                "op,{mode},{byte},{},{},{},{},{},{},{}",
                i.mnemonic(),
                i.advance(),
                u8::from(i.is_available()),
                effects.pop.unwrap(),
                effects.push.unwrap(),
                depth,
                u8::from(i.flow() == Flow::Trap)
            );
        }
        for data in contracts {
            let mut pos = 0;
            while pos < data.len() {
                for final_input in [false, true] {
                    check(profile, &decoder, &data[pos..], pos, final_input);
                    steps += 1;
                }
                let byte = data[pos];
                pos += 1 + if (0x60..=0x7f).contains(&byte) {
                    usize::from(byte - 0x5f)
                } else {
                    0
                };
            }
        }
    }
    for profile in [
        Profile::new(Target::X86, 0),
        Profile::new(Target::Evm, 11),
        current::DEFAULT.with_options(2),
        current::DEFAULT.with_extensions(1),
        current::DEFAULT.with_extensions_hi(1),
        current::DEFAULT.with_extensions_2(1),
    ] {
        assert_eq!(CompactDecoder::new(profile), Err(Error::Profile));
        for data in [&[][..], &[0x7f][..], &[0x1e][..]] {
            for last in [false, true] {
                assert_eq!(
                    current::decode(profile, data, 0, State::default(), last),
                    archived::decode(profile, data, 0, State::default(), last)
                );
            }
        }
    }
    println!("grid={grid} contract_steps={steps} invalid_profiles=36");
}
