//! Selector sweep independent of the recipe table. Walk all ACC indices,
//! VSR extension bits, mask sizes and both byte orders. LLVM checks the
//! printed operands against the original input, independent of the encoder.
#[cfg(feature = "format")]
mod support;
use std::collections::BTreeSet;
use varcha_core::{Error, Flow, Instruction, Profile, State};
use varcha_power::{mma::Operation, *};

fn bytes(order: u64, w: u32) -> [u8; 4] {
    if order == 0 {
        w.to_be_bytes()
    } else {
        w.to_le_bytes()
    }
}

fn samples(order: u64) -> Vec<Vec<u8>> {
    let p = PPC64.with_options(POWER10 | order);
    let mut cases = Vec::new();
    let mut forms = BTreeSet::new();
    // Feed eight-byte pairs first so LLVM never inserts boundary padding.
    for masked in [true, false] {
        for xo in 0..256 {
            let code = 59 << 26 | xo << 3;
            let probe = bytes(order, code | 6);
            let Ok((i, _)) = decode(p, &probe, 0, State::default(), true) else {
                continue;
            };
            let Some(details) = mma::info(&i) else {
                continue;
            };
            let Operation::Ger(_) = details.operation else {
                panic!("{i:?}")
            };
            let mask = if i.mnemonic.starts_with("xvf64") {
                0xfc
            } else if i.mnemonic.starts_with("xvf32") {
                0xff
            } else if i.mnemonic.starts_with("xvi4") {
                0xffff
            } else if i.mnemonic.starts_with("xvi8") {
                0xf0ff
            } else {
                0xc0ff
            };
            for (at, (xa, xb, payload)) in [
                (32, 32, 0),
                (62, 63, 0xffff),
                (0, 0, 0xa5a5),
                (10, 4, 0x5a5a),
                (4, 63, 0x1111),
                (32, 14, 0x2222),
                (30, 30, 0x4444),
                (34, 20, 0x8888),
            ]
            .into_iter()
            .enumerate()
            {
                let w = code
                    | (at as u32) << 23
                    | (xa & 31) << 16
                    | (xb & 31) << 11
                    | (xa >> 5) << 2
                    | (xb >> 5) << 1;
                let mut b = Vec::new();
                if masked {
                    b.extend(bytes(order, 0x0790_0000 | payload & mask));
                }
                b.extend(bytes(order, w));
                let (decoded, _) = decode(p, &b, 0, State::default(), true).unwrap();
                forms.insert(decoded.code);
                cases.push(b);
            }
        }
        assert_eq!(forms.len(), if masked { 29 } else { 58 });
    }
    for selector in [0, 1, 3] {
        for at in 0..8 {
            let w = 0x7c00_0162 | at << 23 | selector << 16;
            cases.push(bytes(order, w).to_vec());
        }
    }
    assert_eq!(cases.len(), 61 * 8);
    cases
}

fn verify(p: Profile, i: Instruction<'_>) {
    let status = vector::effects(&i).unwrap();
    let m = mma::info(&i).unwrap();
    assert_eq!(i.flow, Flow::Next);
    assert_eq!(i.advance as usize, i.bytes.len());
    assert_eq!(vector::required(&i), Some(vector::Level::Power10));
    assert!(i.available && integer::effects(&i).is_none() && fp::effects(&i).is_none());
    assert_eq!(
        (status.vsr_read, status.vsr_written),
        (m.vsr_read, m.vsr_written)
    );
    assert_eq!(i.modifiers & READ_FPSCR != 0, status.fpscr_read != 0);
    assert_eq!(i.modifiers & WRITE_FPSCR != 0, status.fpscr_written != 0);
    assert_eq!(i.modifiers & READ_VSCR != 0, status.vscr_read != 0);
    assert_eq!(i.modifiers & WRITE_VSCR != 0, status.vscr_written != 0);
    assert_eq!(i.modifiers & PREFIXED != 0, m.masks.is_some());
    assert_eq!(i.modifiers & (RECORD | PC_RELATIVE), 0);
    assert_eq!(i.effects.written, 0);
    if let Operation::Ger(op) = m.operation {
        let read = i.mnemonic.ends_with('p') || i.mnemonic.ends_with('n');
        assert_eq!(op.accumulates(), read);
        assert_eq!(i.effects.reads, 6 | u8::from(read));
        assert_eq!(i.effects.writes, 1);
        assert_eq!(m.acc_read, u8::from(read) << m.accumulator);
        assert_eq!(m.acc_written, 1 << m.accumulator);
        assert_eq!(m.vsr_undefined, 15 << (4 * m.accumulator));
        assert_eq!(m.vsr_read & m.vsr_undefined, 0);
        assert_eq!(op.saturates(), i.mnemonic.contains('s'));
        assert_eq!(op.floating_point(), i.mnemonic.contains('f'));
        assert_eq!(status.vscr_written, u32::from(op.saturates()));
        if op.floating_point() {
            assert_eq!(status.fpscr_read & 3, 3);
            // FX, FEX, VX, OX, UX, XX, VXSNAN, VXIMZ and possible VXISI.
            let isi = read || op.rank() == 2;
            assert_eq!(status.fpscr_written, 0xfb10_0000 | u64::from(isi) << 23);
        } else {
            assert_eq!(status.fpscr_written, 0);
        }
    }
    let e = vector::encoding(&i).unwrap();
    for (fields, fixed) in [
        (e.operand_masks, e.fixed_mask),
        (e.prefix_operand_masks, e.prefix_fixed_mask),
    ] {
        let mut seen = fixed;
        for mask in fields {
            assert_eq!(seen & mask, 0);
            seen |= mask;
        }
        assert_eq!(seen, if fixed == 0 { 0 } else { u32::MAX });
    }
    let earlier = PPC64.with_options(POWER9 | (p.options & LITTLE_ENDIAN));
    assert_eq!(
        decode(earlier, i.bytes, 0, State::default(), true),
        Err(Error::Unsupported)
    );
    #[cfg(feature = "encode")]
    {
        let mut out = [0; 8];
        assert_eq!(
            encode(&i, 0x1000, &mut []),
            Err(Error::Capacity(i.bytes.len()))
        );
        assert_eq!(encode(&i, 0x1000, &mut out), Ok(i.bytes.len()));
        assert_eq!(&out[..i.bytes.len()], i.bytes);
    }
    #[cfg(feature = "asm")]
    {
        let raw =
            vector::assemble(p, 0, vector::Op::from_code(i.code).unwrap(), i.operands()).unwrap();
        assert_eq!(raw, Instruction { bytes: &[], ..i });
        let typed = match m.operation {
            Operation::Move(op) => mma::move_acc(p, 0, op, m.accumulator),
            Operation::Ger(op) => {
                let index = |arg| match arg {
                    varcha_core::Operand::Reg(r) => (r - VSR) as u8,
                    _ => panic!(),
                };
                mma::ger(
                    p,
                    0,
                    op,
                    m.accumulator,
                    index(i.operands[1]),
                    index(i.operands[2]),
                    m.masks,
                )
            }
        }
        .unwrap();
        assert_eq!(typed, raw);
    }
}

#[test]
fn selectors_aliases_and_reconstruction() {
    for order in [0, LITTLE_ENDIAN] {
        let p = PPC64.with_options(POWER10 | order);
        let mut ids = BTreeSet::new();
        for b in samples(order) {
            let (i, state) = decode(p, &b, 0, State::default(), true).unwrap();
            assert_eq!(state, State::default());
            ids.insert(i.code);
            verify(p, i);
        }
        assert_eq!(ids.len(), 61);
    }
}

#[cfg(feature = "format")]
#[test]
#[ignore = "uses LLVM_BIN with PowerPC llc and llvm-objcopy"]
fn llvm_mma() {
    for (order, triple) in [
        (0, "-mtriple=powerpc64"),
        (LITTLE_ENDIAN, "-mtriple=powerpc64le"),
    ] {
        let cases = samples(order);
        let mut asm = String::from("module asm \"");
        for b in &cases {
            let p = PPC64.with_options(POWER10 | order);
            let (i, _) = decode(p, b, 0, State::default(), true).unwrap();
            let mut text = String::new();
            format_aliases(&i, false, &mut text).unwrap();
            let (op, args) = text.split_once(' ').unwrap();
            asm.push_str(op);
            asm.push(' ');
            asm.push_str(&args.replace("vs", "").replace("acc", ""));
            asm.push_str("\\0A");
        }
        asm.push_str("\"\n");
        let obj = support::llvm(
            "llc",
            &[triple, "-mcpu=pwr10", "-filetype=obj", "-o", "-"],
            asm.into_bytes(),
        );
        let data = support::llvm(
            "llvm-objcopy",
            &["-O", "binary", "--only-section=.text", "-", "-"],
            obj,
        );
        let mut rest = data.as_slice();
        for (n, b) in cases.iter().enumerate() {
            let (actual, tail) = rest.split_at(b.len());
            assert_eq!(actual, b, "{triple} sample {n}");
            rest = tail;
        }
        assert!(rest.is_empty());
        println!(
            "{triple} verified all 61 MMA forms in {} samples",
            cases.len()
        );
    }
}
