//! Same instruction inputs and expected values as the installed language clients.
#![cfg(all(
    feature = "targets",
    feature = "format",
    feature = "info",
    feature = "encode",
    feature = "layout"
))]

use std::collections::BTreeSet;
use std::fmt::Write;
use varcha::*;

const CASES: &str = include_str!("../../../consumers/examples/parity.psv");
const IP: u64 = 4096;

fn bytes(hex: &str, case: &str) -> Vec<u8> {
    assert!(
        !hex.is_empty()
            && hex.len().is_multiple_of(2)
            && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "{case}: invalid hex {hex:?}"
    );
    (0..hex.len())
        .step_by(2)
        .map(|n| u8::from_str_radix(&hex[n..n + 2], 16).unwrap())
        .collect()
}

// Use the public va_operand_kind numbers without depending on the C binding.
fn operands(i: &Instruction<'_>) -> String {
    let mut out = String::new();
    for &op in i.operands() {
        if !out.is_empty() {
            out.push(',');
        }
        match op {
            Operand::None => unreachable!(),
            Operand::Reg(v) => write!(out, "1:{v}"),
            Operand::Imm(v) => write!(out, "2:{v}"),
            Operand::Signed(v) => write!(out, "3:{v}"),
            Operand::Target(v) => write!(out, "4:{v}"),
            Operand::Mem(m) => write!(
                out,
                "5:{}:{}:{}:{}:{}:{}",
                m.base,
                m.index,
                m.scale,
                m.displacement,
                m.width,
                m.target.map_or_else(|| "-".into(), |v| v.to_string())
            ),
            Operand::Bytes(data) => {
                out.push_str("6:");
                data.iter().try_for_each(|b| write!(out, "{b:02x}"))
            }
            Operand::Index(v) => write!(out, "7:{v}"),
            Operand::Depth(v) => write!(out, "8:{v}"),
        }
        .unwrap();
    }
    if out.is_empty() { "-".into() } else { out }
}

fn effects(e: Effects) -> String {
    format!(
        "{},{},{},{},{},{},{},{},{}",
        e.read,
        e.written,
        e.cleared,
        e.set,
        e.undefined,
        e.reads,
        e.writes,
        e.pop.map_or(-1, i32::from),
        e.push.map_or(-1, i32::from),
    )
}

fn check_buffers(i: &Decoded<'_>, canonical: &[u8], replay_only: bool, text: &str, case: &str) {
    // The formatting sink may write a prefix. Both sizing queries must
    // report the full length, including when exactly one byte is missing.
    assert!(!text.is_empty(), "{case}: missing text");
    let mut formatted = vec![0xa5; text.len()];
    for n in [0, text.len() - 1] {
        assert_eq!(
            format_into(i, Syntax::Default, &mut formatted[..n]),
            Err(Error::Capacity(text.len())),
            "{case}: format capacity {n}"
        );
    }
    assert_eq!(
        format_into(i, Syntax::Default, &mut formatted),
        Ok(text),
        "{case}: text"
    );
    if canonical.is_empty() {
        assert_eq!(i.available, replay_only, "{case}");
        let mut out = [0xa5; 15];
        let expected = if replay_only {
            Error::Context
        } else {
            Error::Profile
        };
        assert_eq!(encode(i, IP, &mut out), Err(expected), "{case}");
        assert_eq!(out, [0xa5; 15], "{case}: partial encode");
        return;
    }
    let mut out = vec![0xa5; canonical.len()];
    for n in [0, canonical.len() - 1] {
        assert_eq!(
            encode(i, IP, &mut out[..n]),
            Err(Error::Capacity(canonical.len())),
            "{case}: encode capacity {n}"
        );
        assert!(out.iter().all(|b| *b == 0xa5), "{case}: partial encode");
    }
    assert_eq!(encode(i, IP, &mut out), Ok(canonical.len()), "{case}");
    assert_eq!(out, canonical, "{case}: canonical bytes");
}

fn check_snapshot(reader: &impl CompactReader, input: &[u8], i: &Decoded<'_>, case: &str) {
    let mut scan = CompactStream::with_ip(reader, input, IP);
    let saved = scan.try_snapshot().expect(case).expect(case);
    assert_eq!(saved, i.snapshot(), "{case}: detached span");
    assert_eq!(scan.try_snapshot(), Ok(None), "{case}: trailing data");
    let restored = saved.view().expect(case);
    assert_eq!(restored.origin(), i.origin(), "{case}: restored origin");
    assert_eq!(restored.edit(), i.edit(), "{case}: restored instruction");
}

#[test]
fn all_named_presets_match_shared_rows() {
    let mut seen = BTreeSet::new();
    let mut inputs = BTreeSet::new();
    for (n, line) in CASES.lines().enumerate().skip(1) {
        let fields = line.splitn(12, '|').collect::<Vec<_>>();
        let row = n + 1;
        let &[
            target,
            preset,
            input,
            canonical,
            code,
            advance,
            flow,
            available,
            modifiers,
            ops,
            fx,
            text,
        ] = fields.as_slice()
        else {
            panic!("parity.psv row {row}: expected 12 fields in {line:?}");
        };
        let case = format!("parity.psv row {row} ({preset}, {input})");
        let id = target.parse::<u16>().expect(&case);
        let profile = named_profile(Target::try_from(id).expect(&case), preset).expect(&case);
        seen.insert((id, preset));
        assert!(
            inputs.insert((id, preset, input)),
            "{case}: duplicate input"
        );
        let input = bytes(input, &case);
        let replay_only = canonical == "context";
        let canonical = if canonical == "-" || replay_only {
            Vec::new()
        } else {
            bytes(canonical, &case)
        };
        let mut d = Decoder::with_ip(profile, &input, IP).expect(&case);
        let i = d.try_decode().expect(&case).expect(&case);
        match profile.target {
            Target::X86 => check_snapshot(
                &x86::CompactDecoder::new(profile).expect(&case),
                &input,
                &i,
                &case,
            ),
            Target::Arm => check_snapshot(
                &arm::CompactDecoder::new(profile).expect(&case),
                &input,
                &i,
                &case,
            ),
            Target::Riscv => check_snapshot(
                &riscv::CompactDecoder::new(profile).expect(&case),
                &input,
                &i,
                &case,
            ),
            Target::Mips => check_snapshot(
                &mips::CompactDecoder::new(profile).expect(&case),
                &input,
                &i,
                &case,
            ),
            Target::Power => check_snapshot(
                &power::CompactDecoder::new(profile).expect(&case),
                &input,
                &i,
                &case,
            ),
            Target::Cil | Target::Evm | Target::Lua | Target::CPython | Target::Wasm => {}
            _ => panic!("{case}: unsupported target"),
        }
        assert_eq!(i.profile, profile, "{case}");
        assert_eq!(i.ip, IP, "{case}");
        assert_eq!(i.bytes, input, "{case}: original bytes");
        assert_eq!(d.position(), input.len(), "{case}: consumed length");
        assert_eq!(d.ip(), profile.next_ip(IP, i.advance), "{case}: next IP");
        assert!(
            d.try_decode().expect(&case).is_none(),
            "{case}: trailing data"
        );
        assert_eq!(i.code.to_string(), code, "{case}: code");
        assert_eq!(i.advance.to_string(), advance, "{case}: advance");
        assert_eq!((i.flow as u8).to_string(), flow, "{case}: flow");
        assert_eq!(
            u8::from(i.available).to_string(),
            available,
            "{case}: available"
        );
        assert_eq!(i.modifiers.to_string(), modifiers, "{case}: modifiers");
        assert_eq!(operands(&i), ops, "{case}: operands");
        assert_eq!(effects(i.effects), fx, "{case}: effects");
        let mut exact = vec![0; input.len()];
        assert_eq!(i.replay(IP, &mut exact), Ok(input.len()), "{case}: replay");
        assert_eq!(exact, input, "{case}: replay bytes");
        check_buffers(&i, &canonical, replay_only, text, &case);
        let mut displayed = String::new();
        let mut pos = 0;
        let mut count = 0;
        varcha::render(
            &i,
            &mut varcha::printing::Printer::new(
                &mut displayed,
                Default::default(),
                None,
                Some(&mut |part| {
                    assert_eq!(pos, part.offset, "{case}");
                    assert!(
                        part.len > 0
                            && part
                                .operand
                                .is_none_or(|n| usize::from(n) < i.operands().len()),
                        "{case}"
                    );
                    pos += part.len;
                    count += usize::from(part.role == varcha::printing::Role::Mnemonic);
                }),
            ),
        )
        .unwrap();
        assert_eq!(
            (displayed.as_str(), pos, count),
            (text, text.len(), 1),
            "{case}"
        );
    }

    let mut expected = BTreeSet::new();
    for target in [
        Target::X86,
        Target::Arm,
        Target::Mips,
        Target::Power,
        Target::Evm,
        Target::Lua,
        Target::CPython,
        Target::Wasm,
        Target::Cil,
        Target::Riscv,
    ] {
        let id = target as u16;
        for &(name, _profile) in presets(target) {
            expected.insert((id, name));
        }
    }
    assert_eq!(expected.len(), 100, "update the shared preset corpus");
    assert_eq!(inputs.len(), 890);
    assert_eq!(seen, expected, "parity.psv must cover every named preset");
}

#[test]
fn two_block_jump_matches_installed_client() {
    // consumers/examples/client.cpp uses this exact input, placement and record order.
    let mut decoder = Decoder::with_ip(x86::DEFAULT, &[0xeb, 0, 0xc3], IP).unwrap();
    let [jump, ret] = core::array::from_fn(|_| decoder.try_decode().unwrap().unwrap().edit());
    let blocks = [
        Block {
            base: 0x2000,
            statements: &[Statement::Instruction(jump)],
        },
        Block {
            base: 0x3000,
            statements: &[Statement::Instruction(ret)],
        },
    ];
    let mut map = [Mapping::default(); 2];
    let mut out = [0; 6];
    assert_eq!(assemble(&blocks, &mut map, &mut out), Ok(6));
    assert_eq!(out, [0xe9, 0xfb, 0x0f, 0, 0, 0xc3]);
    assert!(map[0].widened);
    assert_eq!(map[1].offset, 5);
    assert_eq!(layout_record_count(&blocks, &map), Ok(3));
    let mut records = Vec::new();
    visit_layout(&blocks, &map, &out, |r| records.push(r)).unwrap();
    assert!(
        matches!(
            records.as_slice(),
            [
                Record::Part(Part {
                    ip: 0x2000,
                    offset: 0,
                    len: 5,
                    ..
                }),
                Record::Fixup(Fixup {
                    kind: FieldKind::Relative,
                    offset: 1,
                    len: 4,
                    base: 0x2005,
                    target: 0x3000,
                    ..
                }),
                Record::Part(Part {
                    ip: 0x3000,
                    offset: 5,
                    len: 1,
                    ..
                }),
            ]
        ),
        "{records:?}"
    );
}
