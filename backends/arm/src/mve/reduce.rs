//! DDI 0553B.v. Reductions have a scalar result, even in a VPT block.
//! The selector for a long reduction includes a compressed odd register.
//! 111 is a different instruction, not R15.
use super::*;

const U: u32 = 1 << 28;
const HI: u32 = 7 << 20;
const QN: u32 = 7 << 17;
const QD: u32 = 7 << 13;
const RD: u32 = 15 << 12;
const X: u32 = 1 << 12;
const A: u32 = 1 << 5;
const QM: u32 = 7 << 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Difference,
    Extrema,
    Sum { long: bool, dual: bool },
    Sequence { wrap: bool },
    Pair { to_q: bool },
    Lane,
    Duplicate,
}
use Kind::*;

fn make(code: u32, kind: Kind, name: &'static str, bits: u8) -> Option<Op> {
    Some(op(code, name, Form::Reduce(kind), bits, false))
}

pub(super) fn identify(w: u32) -> Option<Op> {
    if w & 0xffe0_1fe0 == 0xec00_0f00 {
        let to_q = w & (1 << 20) != 0;
        return make(w & 0xfff0_1fe0, Pair { to_q }, "vmov", 32);
    }
    if w & 0xff00_0f90 == 0xee00_0b10 {
        return transfer(w & !15);
    }
    if w & 0xffc1_0f70 == 0xee01_0f60 {
        return sequence(w);
    }
    if w & 0xef80_0e50 != 0xee80_0e00 {
        return None;
    }
    if w & 0x100 == 0 {
        return dual(w);
    }
    if w & 1 != 0 {
        let size = (w >> 20 & 3) as usize;
        if w & 0x0041_00a0 != 0 || size == 3 {
            return None;
        }
        let names = if w & U == 0 {
            ["vabav.s8", "vabav.s16", "vabav.s32"]
        } else {
            ["vabav.u8", "vabav.u16", "vabav.u32"]
        };
        return make(w & !(QN | RD | QM), Difference, names[size], 8 << size);
    }
    if w & 0x10000 != 0 {
        return add(w);
    }
    if w & HI == 6 << 20 {
        return extrema(w);
    }
    dual(w)
}

fn add(w: u32) -> Option<Op> {
    if w & 0x0002_1080 != 0 {
        return None;
    }
    let long = w & HI != HI;
    let code = w & !(QD | QM | if long { HI } else { 0 });
    let size = (w >> 18 & 3) as usize;
    let name = if long {
        match code {
            0xee89_0f00 => "vaddlv.s32",
            0xfe89_0f00 => "vaddlv.u32",
            0xee89_0f20 => "vaddlva.s32",
            0xfe89_0f20 => "vaddlva.u32",
            _ => return None,
        }
    } else {
        let names = match code & !0xc0000 {
            0xeef1_0f00 => ["vaddv.s8", "vaddv.s16", "vaddv.s32"],
            0xfef1_0f00 => ["vaddv.u8", "vaddv.u16", "vaddv.u32"],
            0xeef1_0f20 => ["vaddva.s8", "vaddva.s16", "vaddva.s32"],
            0xfef1_0f20 => ["vaddva.u8", "vaddva.u16", "vaddva.u32"],
            _ => return None,
        };
        *names.get(size)?
    };
    make(code, Sum { long, dual: false }, name, 8 << size)
}

fn extrema(w: u32) -> Option<Op> {
    let code = w & !(RD | QM);
    let size = (w >> 18 & 3) as usize;
    if size == 3 {
        let names = match code & !U {
            0xeeee_0f00 => ["vmaxnmv.f32", "vmaxnmv.f16"],
            0xeeee_0f80 => ["vminnmv.f32", "vminnmv.f16"],
            0xeeec_0f00 => ["vmaxnmav.f32", "vmaxnmav.f16"],
            0xeeec_0f80 => ["vminnmav.f32", "vminnmav.f16"],
            _ => return None,
        };
        let half = usize::from(w & U != 0);
        return Some(op(
            code,
            names[half],
            Form::Reduce(Extrema),
            32 >> half,
            true,
        ));
    }
    let names = match code & !0xc0000 {
        0xeee2_0f00 => ["vmaxv.s8", "vmaxv.s16", "vmaxv.s32"],
        0xfee2_0f00 => ["vmaxv.u8", "vmaxv.u16", "vmaxv.u32"],
        0xeee0_0f00 => ["vmaxav.s8", "vmaxav.s16", "vmaxav.s32"],
        0xeee2_0f80 => ["vminv.s8", "vminv.s16", "vminv.s32"],
        0xfee2_0f80 => ["vminv.u8", "vminv.u16", "vminv.u32"],
        0xeee0_0f80 => ["vminav.s8", "vminav.s16", "vminav.s32"],
        _ => return None,
    };
    make(code, Extrema, names[size], 8 << size)
}

// X exchanges elements in Qn. U and X together are undefined for adds.
// Subtract reuses U as a selector, including VRMLSLDAVH vs VMLSDAV.S8.
fn dual(w: u32) -> Option<Op> {
    let long = w & HI != HI;
    let code = w & !(QN | QD | QM | if long { HI } else { 0 });
    let (bits, names) = match code & !A {
        0xeef0_0f00 => (8, ["vmlav.s8", "vmlava.s8"]),
        0xfef0_0f00 => (8, ["vmlav.u8", "vmlava.u8"]),
        0xeef0_1f00 => (8, ["vmladavx.s8", "vmladavax.s8"]),
        0xeef0_0e00 => (16, ["vmlav.s16", "vmlava.s16"]),
        0xfef0_0e00 => (16, ["vmlav.u16", "vmlava.u16"]),
        0xeef0_1e00 => (16, ["vmladavx.s16", "vmladavax.s16"]),
        0xeef1_0e00 => (32, ["vmlav.s32", "vmlava.s32"]),
        0xfef1_0e00 => (32, ["vmlav.u32", "vmlava.u32"]),
        0xeef1_1e00 => (32, ["vmladavx.s32", "vmladavax.s32"]),
        0xee80_0e00 => (16, ["vmlalv.s16", "vmlalva.s16"]),
        0xfe80_0e00 => (16, ["vmlalv.u16", "vmlalva.u16"]),
        0xee80_1e00 => (16, ["vmlaldavx.s16", "vmlaldavax.s16"]),
        0xee81_0e00 => (32, ["vmlalv.s32", "vmlalva.s32"]),
        0xfe81_0e00 => (32, ["vmlalv.u32", "vmlalva.u32"]),
        0xee81_1e00 => (32, ["vmlaldavx.s32", "vmlaldavax.s32"]),
        0xee80_0f00 => (32, ["vrmlalvh.s32", "vrmlalvha.s32"]),
        0xfe80_0f00 => (32, ["vrmlalvh.u32", "vrmlalvha.u32"]),
        0xee80_1f00 => (32, ["vrmlaldavhx.s32", "vrmlaldavhax.s32"]),
        0xfef0_0e01 => (8, ["vmlsdav.s8", "vmlsdava.s8"]),
        0xfef0_1e01 => (8, ["vmlsdavx.s8", "vmlsdavax.s8"]),
        0xeef0_0e01 => (16, ["vmlsdav.s16", "vmlsdava.s16"]),
        0xeef0_1e01 => (16, ["vmlsdavx.s16", "vmlsdavax.s16"]),
        0xeef1_0e01 => (32, ["vmlsdav.s32", "vmlsdava.s32"]),
        0xeef1_1e01 => (32, ["vmlsdavx.s32", "vmlsdavax.s32"]),
        0xee80_0e01 => (16, ["vmlsldav.s16", "vmlsldava.s16"]),
        0xee80_1e01 => (16, ["vmlsldavx.s16", "vmlsldavax.s16"]),
        0xee81_0e01 => (32, ["vmlsldav.s32", "vmlsldava.s32"]),
        0xee81_1e01 => (32, ["vmlsldavx.s32", "vmlsldavax.s32"]),
        0xfe80_0e01 => (32, ["vrmlsldavh.s32", "vrmlsldavha.s32"]),
        0xfe80_1e01 => (32, ["vrmlsldavhx.s32", "vrmlsldavhax.s32"]),
        _ => return None,
    };
    make(
        code,
        Sum { long, dual: true },
        names[usize::from(w & A != 0)],
        bits,
    )
}

fn sequence(w: u32) -> Option<Op> {
    let wrap = w & QM != QM;
    let size = (w >> 20 & 3) as usize;
    let code = w & !(QN | QD | 0x81 | if wrap { QM } else { 0 });
    let names = match code & !0x0030_0000 {
        0xee01_0f60 => ["viwdup.u8", "viwdup.u16", "viwdup.u32"],
        0xee01_1f60 => ["vdwdup.u8", "vdwdup.u16", "vdwdup.u32"],
        0xee01_0f6e => ["vidup.u8", "vidup.u16", "vidup.u32"],
        0xee01_1f6e => ["vddup.u8", "vddup.u16", "vddup.u32"],
        _ => return None,
    };
    make(code, Sequence { wrap }, names.get(size)?, 8 << size)
}

// Share the VFP form keys, argument order, register views and field codecs.
// VDUP differs from VMOV in permitting VPT predication and forbidding IT.
fn transfer(w: u32) -> Option<Op> {
    if w & 0x0090_0000 == 0x0080_0000 {
        let code = w & !(QN | RD);
        let (bits, name) = match code {
            0xeee0_0b10 => (8, "vdup.8"),
            0xeea0_0b30 => (16, "vdup.16"),
            0xeea0_0b10 => (32, "vdup.32"),
            _ => return None,
        };
        return make(code, Duplicate, name, bits);
    }
    let lane = if w & 0x400000 != 0 {
        0x60
    } else if w & 0x20 != 0 {
        0x40
    } else {
        0
    };
    let code = w & !(0x002f_f000 | lane);
    let (bits, name) = match code {
        0xee40_0b10 => (8, "vmov.8"),
        0xee00_0b30 => (16, "vmov.16"),
        0xee00_0b10 | 0xee10_0b10 => (32, "vmov.32"),
        0xee50_0b10 => (8, "vmov.s8"),
        0xeed0_0b10 => (8, "vmov.u8"),
        0xee10_0b30 => (16, "vmov.s16"),
        0xee90_0b30 => (16, "vmov.u16"),
        _ => return None,
    };
    make(code, Lane, name, bits)
}

pub(super) fn forms() -> impl Iterator<Item = Op> {
    let moves = [
        0xec00_0f00,
        0xec10_0f00,
        0xeee0_0b10,
        0xeea0_0b30,
        0xeea0_0b10,
        0xee40_0b10,
        0xee00_0b30,
        0xee00_0b10,
        0xee10_0b10,
        0xee50_0b10,
        0xeed0_0b10,
        0xee10_0b30,
        0xee90_0b30,
    ];
    let seq_diff = (0..3).flat_map(|size| {
        [
            0xee01_0f60,
            0xee01_1f60,
            0xee01_0f6e,
            0xee01_1f6e,
            0xee80_0f01,
            0xfe80_0f01,
        ]
        .map(|w| w | size << 20)
    });
    let extremes = (0..4).flat_map(|size| {
        [0xeee0_0f00, 0xeee2_0f00, 0xfee0_0f00, 0xfee2_0f00]
            .into_iter()
            .flat_map(move |w| [0, 0x80].map(|min| w | size << 18 | min))
    });
    let adds = [0xeef1_0f00, 0xeef5_0f00, 0xeef9_0f00, 0xee89_0f00]
        .into_iter()
        .flat_map(|w| [0, U, A, U | A].map(|a| w | a));
    let products = [
        0xee80_0e00,
        0xee81_0e00,
        0xee80_0e01,
        0xee81_0e01,
        0xee80_0f00,
    ]
    .into_iter()
    .flat_map(|w| {
        [0, HI].into_iter().flat_map(move |hi| {
            [0, X, U, U | X]
                .into_iter()
                .flat_map(move |x| [0, A].map(|a| w | hi | x | a))
        })
    });
    moves
        .into_iter()
        .chain(seq_diff)
        .chain(extremes)
        .chain(adds)
        .chain(products)
        .filter_map(|code| identify(code).filter(|op| op.code == code))
}

impl Kind {
    pub(super) fn it_only(self) -> bool {
        matches!(self, Lane | Pair { .. })
    }

    #[cfg(feature = "asm")]
    pub(super) fn sample(self, code: u32) -> u32 {
        if self == (Pair { to_q: false }) {
            code | 1 << 16
        } else {
            code
        }
    }

    pub(super) fn constrained(self, args: &[Operand<'_>; 5]) -> bool {
        args.iter().any(|o| matches!(o, Reg(13 | 15)))
            || self == (Pair { to_q: false }) && args[0] == args[1]
    }

    pub(super) fn unpack(self, i: &mut Instruction<'_>, w: u32, f: Op) -> Result<()> {
        let reg = |x: u32| Reg((x & 15) as u16);
        let rd = reg(w >> 12);
        let n = q(w >> 17);
        let m = q(w >> 1);
        let code = f.code;
        let name = f.name;
        let merge = u8::from(vector_then(i).is_some());
        match self {
            Lane | Duplicate => {
                vfp::decode(i, w & !15).ok_or(Error::Invalid)??;
                if w & 15 != 0 {
                    i.modifiers |= TRANSFER_SBZ;
                    i.available = false;
                }
                if self == Duplicate {
                    i.effects.reads |= merge;
                }
            }
            Pair { to_q } => {
                let (t, t2, d, idx) =
                    (reg(w), reg(w >> 16), q(w >> 13), Imm(((w >> 4) & 1).into()));
                if to_q {
                    set(i, code, name, &[d, idx, t, t2], 13, 1);
                } else {
                    set(i, code, name, &[t, t2, d, idx], 4, 3);
                }
            }
            Sequence { wrap } => {
                let d = q(w >> 13);
                let rn = reg((w >> 16) & 14);
                let step = Imm(1 << ((w >> 6 & 2) | (w & 1)));
                if wrap {
                    set(i, code, name, &[d, rn, reg(w | 1), step], 6 | merge, 3);
                } else {
                    set(i, code, name, &[d, rn, step], 2 | merge, 3);
                }
            }
            Extrema => set(i, code, name, &[rd, m], 3, 1),
            Difference => set(i, code, name, &[rd, n, m], 7, 1),
            Sum { long, dual } => {
                // Only A=1 takes an initial value from the scalar(s).
                // A first beat with no active elements still initializes zero.
                let lo = reg((w >> 12) & 14);
                let hi = reg((w >> 19) | 1);
                let writes = if long { 3 } else { 1 };
                let read_dest = if w & A != 0 { writes } else { 0 };
                match (long, dual) {
                    (false, false) => set(i, code, name, &[lo, m], read_dest | 2, writes),
                    (false, true) => set(i, code, name, &[lo, n, m], read_dest | 6, writes),
                    (true, false) => set(i, code, name, &[lo, hi, m], read_dest | 4, writes),
                    (true, true) => set(i, code, name, &[lo, hi, n, m], read_dest | 12, writes),
                }
            }
        }
        i.available &= !self.constrained(&i.operands);
        Ok(())
    }

    #[cfg(feature = "encode")]
    pub(super) fn pack(self, i: &Instruction<'_>, code: u32) -> Result<u32> {
        if self.constrained(&i.operands) {
            return Err(Error::Operand);
        }
        let [a, b, c, d, ..] = i.operands;
        let parity = |o, odd| {
            let r = gpr(o, false)?;
            if (r & 1 != 0) == odd {
                Ok(r)
            } else {
                Err(Error::Operand)
            }
        };
        let fields = match self {
            Lane | Duplicate => return vfp::encode(i, i.ip).ok_or(Error::Operand)?,
            Pair { to_q } => {
                let (t, t2, q, index) = if to_q { (c, d, a, b) } else { (a, b, c, d) };
                let Imm(n @ 0..=1) = index else {
                    return Err(Error::Operand);
                };
                gpr(t, false)? | gpr(t2, false)? << 16 | qbits(q)? << 13 | (n as u32) << 4
            }
            Sequence { wrap } => {
                let (rm, step) = if wrap {
                    (parity(c, true)? & 14, d)
                } else {
                    (0, c)
                };
                let Imm(inc @ (1 | 2 | 4 | 8)) = step else {
                    return Err(Error::Operand);
                };
                let bits = inc.trailing_zeros();
                qbits(a)? << 13 | parity(b, false)? << 16 | rm | (bits & 2) << 6 | bits & 1
            }
            Extrema => gpr(a, false)? << 12 | qbits(b)? << 1,
            Difference => gpr(a, false)? << 12 | qbits(b)? << 17 | qbits(c)? << 1,
            Sum { long, dual } => {
                let lo = parity(a, false)? << 12;
                let (hi, x, y) = if long {
                    ((parity(b, true)? >> 1) << 20, c, d)
                } else {
                    (0, b, c)
                };
                let sources = if dual {
                    qbits(x)? << 17 | qbits(y)? << 1
                } else {
                    qbits(x)? << 1
                };
                lo | hi | sources
            }
        };
        Ok(code | fields)
    }

    #[cfg(feature = "format")]
    pub(super) fn render_move(
        self,
        i: &Instruction<'_>,
        o: &mut varcha_core::printing::Printer<'_, '_>,
    ) -> core::fmt::Result {
        use core::fmt::{Error as E, Write};
        use varcha_core::printing::Role;
        let Pair { to_q } = self else {
            return vfp::render(i, o, print::COND).ok_or(E)?;
        };
        o.group(Role::Mnemonic, |o| {
            o.write_str("vmov")?;
            if let Some(cc) = condition(i) {
                o.write_str(print::COND[cc as usize])?
            }
            Ok(())
        })?;
        let q = if to_q { 0 } else { 2 };
        let Imm(idx @ 0..=1) = i.operands[q + 1] else {
            return Err(E);
        };
        for j in 0..4 {
            o.separator(j == 0)?;
            let lane = j == q || j == q + 1;
            let k = if lane { q } else { j };
            o.operand(k);
            let Reg(r) = i.operands[k] else { return Err(E) };
            print::reg(o, r, false)?;
            if lane {
                o.operand(q + 1);
                o.write_char('[')?;
                o.unsigned(if j == q { idx + 2 } else { idx })?;
                o.write_char(']')?;
            }
        }
        Ok(())
    }
}
