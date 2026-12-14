//! Exercise selection without feeding the source code ID to the builder.
//! Input bytes come from iced and XED. This is a reconstruction check,
//! separate from their independent decoder and encoder comparisons.
use std::collections::{BTreeMap, BTreeSet};
use varcha_core::{
    Instruction,
    Operand::{self, *},
    Profile,
};
use varcha_x86::{Mnemonic::*, Modifiers as M, *};

#[derive(Debug, Default)]
pub(super) struct Rebuild {
    pub excluded: [usize; 3],
    modes: [usize; 3],
    names: BTreeSet<&'static str>,
    same: usize,
    signed: usize,
    attributes: usize,
    modifiers: usize,
}

impl Rebuild {
    pub(super) fn totals(&self) -> ([usize; 3], usize, usize, usize, usize, usize) {
        (
            self.modes,
            self.names.len(),
            self.same,
            self.signed,
            self.attributes,
            self.modifiers,
        )
    }
    pub(super) fn check(&mut self, scalar: &BTreeMap<&str, Mnemonic>, i: &Instruction<'_>) {
        if knc_form(i).is_some() {
            self.excluded[0] += 1;
            return;
        }
        if VectorCandidate::from_code(i.code).is_some() {
            self.excluded[1] += 1;
            return;
        }
        if !i.available {
            assert_eq!(
                diagnostics(i, Option::None).unwrap().fault,
                Some(Exception::InvalidOpcode),
                "{i:?}"
            );
            assert!(encode(i, i.ip, &mut [0; 15]).is_err());
            self.excluded[2] += 1;
            return;
        }
        let Some(op) = scalar
            .get(i.mnemonic)
            .copied()
            .or_else(|| Mnemonic::named(i.mnemonic).ok())
        else {
            assert!(matches!(i.mnemonic, "reservednop" | "undoc"), "{i:?}");
            return;
        };
        let op = match op {
            Call if far_offset_bits(i).is_some() => CallFar,
            Jmp if far_offset_bits(i).is_some() => JmpFar,
            other => other,
        };
        let p = i.profile;
        let flags = choices(i, op);
        let chosen =
            select(p, op, i.operands(), flags).unwrap_or_else(|e| panic!("{e:?} {flags:?} {i:?}"));
        let mut out = [0; 15];
        let n =
            encode(&chosen, i.ip, &mut out).unwrap_or_else(|e| panic!("{e:?} {i:?} {chosen:?}"));
        let raw = &out[..n];
        let j = decode_fields(p, raw, i.ip, true).unwrap().0;
        assert!(j.available && j.bytes == raw, "{i:?} {j:?}");
        assert_eq!(
            (j.code, j.modifiers),
            (chosen.code, chosen.modifiers),
            "{i:?} {j:?}"
        );
        assert!(
            j.mnemonic == i.mnemonic || (i.mnemonic, j.mnemonic) == ("sal", "shl"),
            "{i:?} {j:?}"
        );
        assert_eq!(
            (
                i.flow,
                i.effects,
                x87_stack(i),
                conditional_compare(i),
                hle(i),
                has_bnd_prefix(i),
                far_offset_bits(i)
            ),
            (
                j.flow,
                j.effects,
                x87_stack(&j),
                conditional_compare(&j),
                hle(&j),
                has_bnd_prefix(&j),
                far_offset_bits(&j)
            ),
            "{i:?} {j:?}"
        );
        assert_eq!(i.operands().len(), j.operands().len());
        for (&a, &b) in i.operands().iter().zip(j.operands()) {
            match (a, b) {
                (Imm(v), Signed(w)) if v <= 127 && v as i64 == w => self.signed += 1,
                _ => assert_eq!(logical(a, op), logical(b, op), "{i:?} {j:?}"),
            }
        }
        if width(i) != width(&j) {
            // Operands checked above already fix selector widths. The
            // unambiguous forms need no redundant size prefix.
            assert!(
                matches!(op, Arpl | Nop)
                    || matches!(op, Mov | Descriptor(_))
                        && i.operands()
                            .iter()
                            .any(|o| matches!(o, Mem(m) if m.width == 16)),
                "{i:?} {j:?}"
            );
            self.attributes += 1;
        }
        if i.modifiers != j.modifiers {
            // Compare all user-selectable properties again. A promoted
            // APX encoding may shrink and unrequested prefixes may drop.
            assert_eq!(choices(&j, op), flags, "{i:?} {j:?}");
            let delta = i.modifiers ^ j.modifiers;
            let ignored = HINT_F2 | HINT_F3 | HINT_66 | SEGMENT_MASK | ADDR_OVERRIDE;
            assert_eq!(delta & !(ignored | EVEX | REX2), 0, "{i:?} {j:?}");
            assert_eq!(j.modifiers & delta & ignored, 0, "{i:?} {j:?}");
            if delta & (EVEX | REX2) != 0 {
                assert_eq!(i.modifiers & (EVEX | REX2), EVEX);
                assert!(matches!(j.modifiers & (EVEX | REX2), 0 | REX2));
            }
            self.modifiers += 1;
        }
        self.modes[match p.mode {
            16 => 0,
            32 => 1,
            64 => 2,
            _ => unreachable!(),
        }] += 1;
        self.same += usize::from(i.bytes == raw);
        self.names.insert(i.mnemonic);
    }
}

fn logical(arg: Operand<'_>, op: Mnemonic) -> Operand<'_> {
    match arg {
        Reg(r @ 65..=96) if op == Arpl => Reg(r - 32),
        Mem(mut m) if m.target.is_some() => {
            m.displacement = 0;
            Mem(m)
        }
        a => a,
    }
}

pub(super) fn profile(row: &[&str]) -> Profile {
    let mut p = Profile {
        mode: row[0].parse().unwrap(),
        ..DEFAULT
    };
    match row[7] {
        "default" => {}
        "+force-reserved-nop" => p.extensions_hi |= FORCE_RESERVED_NOP,
        "+mpx" => p.extensions_hi |= MPX,
        "-bmi1" => p.options &= !BMI1,
        "-lzcnt" => p.options &= !LZCNT,
        "-sev-es" => p.extensions_hi &= !SEV_ES,
        "+no-wbnoinvd" => p.extensions_hi |= NO_WBNOINVD,
        "+p5-rep" => p.extensions_hi |= P5_REP,
        "+no-pause" => p.extensions_hi |= NO_PAUSE,
        "+short-ud0" => p.extensions |= SHORT_UD0,
        other => panic!("unrecognized XED profile: {other}"),
    }
    p
}

// The XED identities differ, so these rows stay outside the positive
// IFORM counts. Build Varcha's interpretation directly from static inputs.
pub(super) fn vendor_difference(row: &[&str]) {
    use super::fixture::hex;
    use varcha_core::Error;
    let p = profile(row);
    let bytes = hex(row[3]);
    let (name, args, flags, canonical): (_, &[Operand<'_>], _, &[_]) = match (p.mode, row[3]) {
        (64, "f34790") => {
            assert_eq!(
                (row[2], row[7], row[8]),
                ("NOP_90", "+no-pause", "no-pause-rexb")
            );
            (
                "xchg",
                &[
                    Register::gpr(8, 32).unwrap().operand(),
                    Register::EAX.operand(),
                ],
                M::REP,
                &[0xf3, 0x41, 0x90],
            )
        }
        (16 | 32 | 64, "f30f01fd") | (64, "f34f0f01fd") => {
            assert_eq!((row[2], row[7]), ("RDPRU", "default"));
            assert_eq!(
                row[8],
                if p.mode == 64 {
                    "rmpquery"
                } else {
                    "rmpquery-mode"
                }
            );
            ("rmpquery", &[], M::NONE, &[0xf3, 0x0f, 0x01, 0xfd])
        }
        _ => panic!("unexpected XED difference {row:?}"),
    };
    let i = decode_fields(p, &bytes, 4096, true).unwrap().0;
    assert_eq!(i.bytes, bytes);
    assert_eq!((i.mnemonic, i.operands()), (name, args));
    assert_eq!(i.modifiers, if flags == M::REP { HINT_F3 } else { 0 });
    let selected = select(p, Mnemonic::named(name).unwrap(), args, flags);
    let mut out = [0; 15];
    if p.mode != 64 {
        assert!(!i.available && diagnostics(&i, Option::None).unwrap().invalid_mode);
        assert!(row[12].is_empty());
        assert_eq!(selected, Err(Error::Profile));
        assert_eq!(exact(&i, args), Err(Error::Profile));
        assert_eq!(from_code(p, i.code, i.modifiers, args), Err(Error::Profile));
        assert_eq!(encode(&i, i.ip, &mut out), Err(Error::Profile));
        assert_eq!(
            decode_fields(
                p.with_options(p.options | STRICT_ENCODING),
                &bytes,
                i.ip,
                true
            ),
            Err(Error::Invalid)
        );
        return;
    }
    assert!(i.available);
    assert_eq!(hex(row[12]), canonical);
    for constructed in [
        selected.unwrap(),
        exact(&i, args).unwrap(),
        from_code(p, i.code, i.modifiers, args).unwrap(),
    ] {
        assert_eq!(
            (constructed.code, constructed.modifiers),
            (i.code, i.modifiers)
        );
        let n = encode(&constructed, i.ip, &mut out).unwrap();
        assert_eq!(&out[..n], canonical);
    }
}

fn choices(i: &Instruction<'_>, op: Mnemonic) -> M {
    let mut flags = M::NONE;
    let mods = i.modifiers;
    for (bit, flag) in [(NF, M::NF), (ZU, M::ZU), (LOCK, M::LOCK)] {
        if mods & bit != 0 {
            flags = flags | flag;
        }
    }
    if let Some((_, dfv)) = conditional_compare(i) {
        flags = flags | M::default_flags(dfv).unwrap();
    }
    if let Some(hint) = hle(i) {
        flags = flags
            | match hint {
                Hle::Xacquire => M::XACQUIRE,
                Hle::Xrelease => M::XRELEASE,
            };
    }
    if has_bnd_prefix(i) {
        flags = flags | M::BND;
    }
    let embedded =
        matches!(op, Nop | Xchg) && matches!(i.bytes.get(i.opcode_offset), Some(0x90..=0x97));
    if (embedded || matches!(op, StringForm(..) | Ret | PadLock(_))) && mods & HINT_F3 != 0 {
        flags = flags | M::REP;
    }
    if (embedded || matches!(op, StringForm(..))) && mods & HINT_F2 != 0 {
        flags = flags | M::REPNE;
    }
    if matches!(op, Push | Pop | Pushf | Popf | Leave | Enter) {
        flags = flags
            | match width(i) {
                16 => M::STACK16,
                32 => M::STACK32,
                64 => M::STACK64,
                _ => unreachable!(),
            };
    }
    if matches!(op, Descriptor(_))
        && matches!(i.operands[0], Mem(_))
        && matches!((i.profile.mode, width(i)), (16, 32) | (32 | 64, 16))
    {
        flags = flags | M::OPERAND_OVERRIDE;
    }
    if matches!(i.operands[0], Target(_)) && op != Jmpabs {
        if width(i) > 8 && matches!(op, Jmp | Jcc(_)) {
            flags = flags | M::NEAR;
        }
        let bits = if op == Xbegin {
            width(i) as u8
        } else {
            branch_bits(i.profile, (width(i) / 8) as u8, mods)
        };
        flags = flags | branch(bits);
    }
    if (matches!(op, CallFar | JmpFar | Historical(HistoricalOp::Jmpe))
        && matches!(i.operands[0], Imm(_)))
        || matches!(op, Retf | Ret)
    {
        flags = flags | branch(width(i) as u8);
    }
    let sized = matches!(op, Fixed(o) if o.address_sized())
        || matches!(
            op,
            StringForm(..) | Xlatb | PadLock(_) | Loop | Loopne | Loope
        )
        || i.operands()
            .iter()
            .any(|o| matches!(o, Mem(x) if x.base == 0 && x.index == 0));
    if sized && mods & ADDR_OVERRIDE != 0 {
        flags = flags | M::ADDRESS_OVERRIDE;
    }
    let implicit = matches!(
        op,
        Xlatb
            | Fixed(Fixed01::Monitor | Fixed01::Monitorx | Fixed01::Clzero)
            | StateForm(StateOp::Umonitor)
            | StringForm(
                StringOp::Movs | StringOp::Cmps | StringOp::Lods | StringOp::Outs,
                _
            )
    );
    let memory = op != Lea && i.operands().iter().any(|o| matches!(o, Mem(_)));
    flags
        | match ((mods & SEGMENT_MASK) >> 8, op) {
            (0x3e, Call | Jmp) if matches!(i.operands[0], Mem(_) | Reg(_)) => M::NOTRACK,
            (0x3e, Jcc(_)) => M::HINT_TAKEN,
            (0x2e, Jcc(_)) => M::HINT_NOT_TAKEN,
            (seg, _) if seg != 0 && (memory || implicit) => match seg {
                0x26 => M::ES,
                0x2e => M::CS,
                0x36 => M::SS,
                0x3e => M::DS,
                0x64 => M::FS,
                0x65 => M::GS,
                _ => unreachable!(),
            },
            _ => M::NONE,
        }
}

fn branch(bits: u8) -> M {
    match bits {
        16 => M::BRANCH16,
        32 => M::BRANCH32,
        64 => M::BRANCH64,
        _ => unreachable!(),
    }
}
