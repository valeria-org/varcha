//! Tests for `varcha_lua::select` covering all 409 dialect/opcode pairs.
#![cfg(feature = "asm")]

use varcha_core::{Error, Operand, Profile, State, Target};
use varcha_lua::*;

fn sample_operands(d: Dialect, op: u8, form: &Form) -> Vec<Operand<'static>> {
    let mut ops = Vec::new();
    for &kind in &form.fields {
        let opnd = match kind {
            Kind::Unused => continue,
            Kind::Destination | Kind::Register | Kind::InOut | Kind::Rk => Operand::Reg(1),
            Kind::Constant | Kind::Prototype | Kind::Upvalue | Kind::SetUpvalue => {
                Operand::Index(0)
            }
            Kind::Literal => match (d, op) {
                (Dialect::Lua51, 34) | (Dialect::Lua52, 36) | (Dialect::Lua53, 43) => {
                    Operand::Imm(1)
                }
                _ => Operand::Imm(0),
            },
            Kind::Signed => Operand::Signed(0),
            Kind::Relative | Kind::Forward | Kind::Backward => Operand::Target(4),
            Kind::SkipLoop => Operand::Target(8),
        };
        ops.push(opnd);
    }
    match (d, op) {
        (Dialect::Lua52, 2) | (Dialect::Lua53, 2) | (Dialect::Lua54, 4) => {
            ops.push(Operand::Index(1));
        }
        (Dialect::Lua54, 19) => {
            ops.push(Operand::Imm(0));
        }
        _ => {}
    }
    ops
}

fn is_extra(d: Dialect, op: u8) -> bool {
    matches!(
        (d, op),
        (Dialect::Lua52, 39) | (Dialect::Lua53, 46) | (Dialect::Lua54, 82)
    )
}

#[test]
fn select_covers_all_409_dialect_opcode_pairs() {
    let mut count = 0usize;
    for d in DIALECTS {
        let slots = 1u16 << d.opcode_bits();
        for op in 0..slots {
            let op = op as u8;
            let Some(form) = d.form(op) else {
                continue;
            };
            count += 1;
            let extra = is_extra(d, op);
            let args = sample_operands(d, op, form);
            let raw_args: Vec<_> = if extra {
                args.clone()
            } else {
                let n = form.fields.iter().filter(|&&k| k != Kind::Unused).count();
                args[..n].to_vec()
            };
            for order in [0, BIG_ENDIAN] {
                let raw_profile = d.profile().with_options(order | RAW_WORDS);
                let via_select = select(raw_profile, 0, form.name, &raw_args).unwrap();
                let via_lower =
                    select(raw_profile, 0, &form.name.to_ascii_lowercase(), &raw_args).unwrap();
                let via_assemble = assemble(raw_profile, op, &raw_args).unwrap();
                assert_eq!(via_select, via_assemble);
                assert_eq!(via_lower, via_assemble);
                assert_eq!(via_select.code, d.form_id(op));
                assert_eq!(via_select.mnemonic, form.name);
                assert_eq!(exact(&via_select), Ok(via_select));

                let mut buf = [0u8; 8];
                let n = encode(&via_select, 0, &mut buf).unwrap();
                assert_eq!(n, 4);
                let (decoded, _) =
                    decode(raw_profile, &buf[..n], 0, State::default(), true).unwrap();
                assert_eq!(decoded.code, d.form_id(op));
                assert_eq!(decoded.mnemonic, form.name);

                let grouped = d.profile().with_options(order);
                if extra {
                    assert_eq!(select(grouped, 0, form.name, &args), Err(Error::Context));
                } else {
                    let g = select(grouped, 0, form.name, &args).unwrap();
                    let ga = assemble(grouped, op, &args).unwrap();
                    assert_eq!(g, ga);
                    let m = encode(&g, 0, &mut buf).unwrap();
                    let (gd, _) = decode(grouped, &buf[..m], 0, State::default(), true).unwrap();
                    assert_eq!(gd.code, d.form_id(op));
                    assert_eq!(gd.mnemonic, form.name);
                }
            }
        }
    }
    assert_eq!(count, 409);
}

#[test]
fn select_dialect_separation_errors_and_lua51_closure() {
    assert_eq!(
        select(
            Dialect::Jit21.profile(),
            0,
            "BNOT",
            &[Operand::Reg(0), Operand::Reg(1)]
        ),
        Err(Error::Unsupported)
    );
    assert_eq!(
        select(
            Dialect::Jit21BitOps.profile(),
            0,
            "BNOT",
            &[Operand::Reg(0), Operand::Reg(1)]
        )
        .unwrap()
        .code,
        Dialect::Jit21BitOps.form_id(89)
    );
    assert_eq!(
        select(Dialect::Jit21.profile(), 0, "FUNCF", &[Operand::Reg(2)])
            .unwrap()
            .code,
        Dialect::Jit21.form_id(89)
    );
    assert_eq!(
        select(
            Dialect::Jit21BitOps.profile(),
            0,
            "FUNCF",
            &[Operand::Reg(2)]
        )
        .unwrap()
        .code,
        Dialect::Jit21BitOps.form_id(96)
    );
    assert_eq!(
        select(
            DEFAULT,
            0,
            "GETGLOBAL",
            &[Operand::Reg(0), Operand::Index(0)]
        ),
        Err(Error::Unsupported)
    );
    assert_eq!(
        select(
            Dialect::Lua51.profile(),
            0,
            "MMBIN",
            &[Operand::Reg(0), Operand::Reg(1), Operand::Imm(6)]
        ),
        Err(Error::Unsupported)
    );
    assert_eq!(
        select(Profile::new(Target::Riscv, 54), 0, "MOVE", &[]),
        Err(Error::Unsupported)
    );
    assert_eq!(
        select(DEFAULT.with_options(1 << 4), 0, "MOVE", &[]),
        Err(Error::Profile)
    );

    let caps = [0u8, 0, 0, 0, 4, 0, 0x80, 0];
    let p51 = Dialect::Lua51.profile();
    let cl = select(
        p51,
        0,
        "CLOSURE",
        &[Operand::Reg(0), Operand::Index(0), Operand::Bytes(&caps)],
    )
    .unwrap();
    assert_eq!(cl.advance, 12);
    let mut out = [0u8; 12];
    assert_eq!(encode(&cl, 0, &mut out), Ok(12));
    assert_eq!(&out[4..], &caps);
    assert_eq!(
        select(
            p51.with_options(RAW_WORDS),
            0,
            "CLOSURE",
            &[Operand::Reg(0), Operand::Index(0), Operand::Bytes(&caps)],
        ),
        Err(Error::Operand)
    );
}
