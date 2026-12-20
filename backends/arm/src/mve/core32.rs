//! Armv8.1-M Mainline selects and the MVE shifts on core registers.
//! These occupy Thumb patterns otherwise resembling ORRS with SP or PC.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Select,
    ShortImm,
    LongImm,
    ShortReg,
    LongReg,
    SatReg,
}
use Kind::*;
const CODES: [u32; 21] = [
    0xea50_8000,
    0xea50_9000,
    0xea50_a000,
    0xea50_b000,
    0xea50_0f0f,
    0xea50_0f1f,
    0xea50_0f2f,
    0xea50_0f3f,
    0xea50_010f,
    0xea50_011f,
    0xea50_012f,
    0xea51_010f,
    0xea51_011f,
    0xea51_012f,
    0xea51_013f,
    0xea50_0f0d,
    0xea50_0f2d,
    0xea50_010d,
    0xea50_012d,
    0xea51_010d,
    0xea51_012d,
];
pub(super) fn forms() -> impl Iterator<Item = Op> {
    CODES.into_iter().filter_map(identify)
}
pub(super) fn identify(w: u32) -> Option<Op> {
    if w >> 20 != 0xea5 {
        return None;
    }
    let high = w >> 8 & 15;
    let sub = w >> 4 & 3;
    let bit = w >> 16 & 1;
    let (kind, id) = match w & 15 {
        13 if high & 1 != 0 && sub & 1 == 0 && w & 0x40 == 0 => {
            if high == 15 && w & 0x80 == 0 {
                (ShortReg, 15 + sub / 2)
            } else if high == 15 {
                return None;
            } else if bit == 0 && w & 0x80 == 0 {
                (LongReg, 17 + sub / 2)
            } else if bit == 1 {
                (SatReg, 19 + sub / 2)
            } else {
                return None;
            }
        }
        13 => return None,
        _ if w >> 12 & 12 == 8 => (Select, w >> 12 & 3),
        15 if high & 1 != 0 && w & 0x8000 == 0 => {
            if high == 15 {
                (ShortImm, 4 + sub)
            } else if bit == 0 && sub != 3 {
                (LongImm, 8 + sub)
            } else if bit == 1 {
                (LongImm, 11 + sub)
            } else {
                return None;
            }
        }
        _ => return None,
    };
    let name = [
        "csel", "csinc", "csinv", "csneg", "uqshl", "urshr", "srshr", "sqshl", "lsll", "lsrl",
        "asrl", "uqshll", "urshrl", "srshrl", "sqshll", "uqrshl", "sqrshr", "lsll", "asrl",
        "uqrshll", "sqrshrl",
    ][id as usize];
    Some(op(
        CODES[id as usize],
        name,
        Form::Core(kind),
        if matches!(kind, LongReg | LongImm | SatReg) {
            64
        } else {
            32
        },
        false,
    ))
}
impl Kind {
    #[cfg(feature = "asm")]
    pub(super) fn sample(self, code: u32) -> u32 {
        if matches!(self, LongReg | ShortReg | SatReg) {
            code | 4 << 12
        } else {
            code
        }
    }
    pub(super) fn constrained(self, args: &[Operand<'_>; 5]) -> bool {
        if args.iter().any(|o| matches!(o, Reg(13 | 15))) {
            return true;
        }
        let [a, b, c, d, ..] = *args;
        match self {
            Select => !matches!(d, Imm(0..=13)),
            ShortReg => a == b,
            LongReg => a == c || b == c,
            SatReg => a == d || b == d,
            _ => false,
        }
    }
    pub(super) fn unpack(self, i: &mut Instruction<'_>, w: u32, f: Op) -> Result<u8> {
        if i.modifiers & IN_VPT != 0 || self == Select && i.modifiers & IN_IT != 0 {
            return Err(Error::Context);
        }
        let r = |bits: u32| Reg((bits & 15) as u16);
        let zr = |bits| if r(bits) == Reg(15) { Reg(ZR) } else { r(bits) };
        let lo = r((w >> 16) & 14);
        let hi = r(w >> 8);
        let m = r(w >> 12);
        let count = (w >> 10 & 28) | (w >> 6 & 3);
        let amount = Imm(if count == 0 { 32 } else { count.into() });
        let key = f.code;
        let name = f.name;
        match self {
            Select => {
                let cc = w >> 4 & 15;
                let (n, m) = (zr(w >> 16), zr(w));
                set(
                    i,
                    key,
                    name,
                    &[hi, n, m, Imm(cc.into())],
                    (u8::from(n != Reg(ZR)) * 2) | (u8::from(m != Reg(ZR)) * 4),
                    1,
                );
                i.effects.read |=
                    [ZF, CF, NF, VF, CF | ZF, NF | VF, NF | VF | ZF, 0][(cc >> 1) as usize];
            }
            ShortImm => set(i, key, name, &[r(w >> 16), amount], 1, 1),
            ShortReg => set(i, key, name, &[r(w >> 16), m], 3, 1),
            LongImm => set(i, key, name, &[lo, hi, amount], 3, 3),
            LongReg => set(i, key, name, &[lo, hi, m], 7, 3),
            SatReg => set(
                i,
                key,
                name,
                &[lo, hi, Imm(if w & 0x80 == 0 { 64 } else { 48 }), m],
                11,
                3,
            ),
        }
        if name.starts_with("sq") || name.starts_with("uq") {
            i.effects.read |= media::Q;
            i.effects.written |= media::Q;
        }
        i.available =
            (self == Select || i.profile.options & MVE != 0) && !self.constrained(&i.operands);
        Ok(0)
    }
    #[cfg(feature = "encode")]
    pub(super) fn pack(self, i: &Instruction<'_>, code: u32) -> Result<u32> {
        if self != Select && i.profile.options & MVE == 0 {
            return Err(Error::Profile);
        }
        if self.constrained(&i.operands) {
            return Err(Error::Operand);
        }
        let [a, b, c, d, ..] = i.operands;
        let amount = |x| match x {
            Imm(k @ 1..=32) => Ok(((k as u32 & 28) << 10) | ((k as u32 & 3) << 6)),
            _ => Err(Error::Operand),
        };
        let pair = || {
            let l = gpr(a, false)?;
            let h = gpr(b, false)?;
            if l & 1 != 0 || h & 1 == 0 {
                return Err(Error::Operand);
            }
            Ok(l << 16 | h << 8)
        };
        let bits = match self {
            Select => gpr(a, false)? << 8 | gpr(b, true)? << 16 | gpr(c, true)? | imm(d)? << 4,
            ShortImm => gpr(a, false)? << 16 | amount(b)?,
            ShortReg => gpr(a, false)? << 16 | gpr(b, false)? << 12,
            LongImm => pair()? | amount(c)?,
            LongReg => pair()? | gpr(c, false)? << 12,
            SatReg => {
                pair()?
                    | match c {
                        Imm(64) => 0,
                        Imm(48) => 0x80,
                        _ => return Err(Error::Operand),
                    }
                    | gpr(d, false)? << 12
            }
        };
        Ok(code | bits)
    }
}

#[cfg(feature = "format")]
pub(super) fn render(
    i: &Instruction<'_>,
    f: Op,
    o: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use core::fmt::{Error as E, Write};
    use varcha_core::printing::Role;
    let cond = [
        "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al",
        "nv",
    ];
    let mut name = f.name;
    let select = f.form == Form::Core(Select);
    let [_, n, m, cc, ..] = i.operands;
    let alias =
        select && n == m && f.name != "csel" && matches!(cc, Imm(0..=13)) && !o.options.no_aliases;
    let set = alias && n == Reg(ZR) && f.name != "csneg";
    if alias {
        name = match (name, set) {
            ("csinc", true) => "cset",
            ("csinv", true) => "csetm",
            ("csinc", _) => "cinc",
            ("csinv", _) => "cinv",
            _ => "cneg",
        };
    }
    o.group(Role::Mnemonic, |o| {
        o.write_str(name)?;
        if let Some(cc) = condition(i) {
            o.write_str(cond[cc as usize])?
        }
        Ok(())
    })?;
    for (j, &a) in i.operands().iter().enumerate() {
        if alias && j == 2 || set && j == 1 {
            continue;
        }
        o.separator(j == 0)?;
        o.operand(j);
        match a {
            Reg(ZR) => o.tag(Role::Register, "zr")?,
            Reg(k) => print::reg(o, k, false)?,
            Imm(c @ 0..=15) if select && j == 3 => {
                o.tag(Role::Keyword, cond[c as usize ^ usize::from(alias)])?
            }
            Imm(n) if !select => {
                o.write_char('#')?;
                o.unsigned(n)?;
            }
            _ => return Err(E),
        }
    }
    Ok(())
}
