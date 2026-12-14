//! Scalar binary floating point, Power ISA 3.1C Book I §4.6.
//! The fixed opcode bits are shared by decoding, editing and construction.
use super::*;

pub(crate) mod effects;
pub use effects::{Effects, effects};

/// A base operation. The record bit and prefix R bit are independent of this ID.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Op(u32);

impl Op {
    pub const fn code(self) -> u32 {
        self.0
    }
}

const fn x(primary: u32, xo: u32) -> Op {
    Op(primary << 26 | xo << 1)
}

const fn from_status(sub: u32) -> Op {
    Op(x(63, 583).0 | sub << 16)
}

const fn prefix(suffix: u32) -> Op {
    Op(1 << 26 | suffix << 1)
}

pub const LFS: Op = x(48, 0);
pub const LFSU: Op = x(49, 0);
pub const LFD: Op = x(50, 0);
pub const LFDU: Op = x(51, 0);
pub const STFS: Op = x(52, 0);
pub const STFSU: Op = x(53, 0);
pub const STFD: Op = x(54, 0);
pub const STFDU: Op = x(55, 0);
pub const LFDP: Op = x(57, 0);
pub const STFDP: Op = x(61, 0);
pub const LFSX: Op = x(31, 535);
pub const LFSUX: Op = x(31, 567);
pub const LFDX: Op = x(31, 599);
pub const LFDUX: Op = x(31, 631);
pub const STFSX: Op = x(31, 663);
pub const STFSUX: Op = x(31, 695);
pub const STFDX: Op = x(31, 727);
pub const STFDUX: Op = x(31, 759);
pub const LFDPX: Op = x(31, 791);
pub const LFIWAX: Op = x(31, 855);
pub const LFIWZX: Op = x(31, 887);
pub const STFDPX: Op = x(31, 919);
pub const STFIWX: Op = x(31, 983);
pub const PLFS: Op = prefix(48);
pub const PLFD: Op = prefix(50);
pub const PSTFS: Op = prefix(52);
pub const PSTFD: Op = prefix(54);

pub const FMR: Op = x(63, 72);
pub const FNEG: Op = x(63, 40);
pub const FABS: Op = x(63, 264);
pub const FNABS: Op = x(63, 136);
pub const FCPSGN: Op = x(63, 8);
pub const FMRGEW: Op = x(63, 966);
pub const FMRGOW: Op = x(63, 838);
pub const FADD: Op = x(63, 21);
pub const FADDS: Op = x(59, 21);
pub const FSUB: Op = x(63, 20);
pub const FSUBS: Op = x(59, 20);
pub const FMUL: Op = x(63, 25);
pub const FMULS: Op = x(59, 25);
pub const FDIV: Op = x(63, 18);
pub const FDIVS: Op = x(59, 18);
pub const FSQRT: Op = x(63, 22);
pub const FSQRTS: Op = x(59, 22);
pub const FRE: Op = x(63, 24);
pub const FRES: Op = x(59, 24);
pub const FRSQRTE: Op = x(63, 26);
pub const FRSQRTES: Op = x(59, 26);
pub const FTDIV: Op = x(63, 128);
pub const FTSQRT: Op = x(63, 160);
pub const FMADD: Op = x(63, 29);
pub const FMADDS: Op = x(59, 29);
pub const FMSUB: Op = x(63, 28);
pub const FMSUBS: Op = x(59, 28);
pub const FNMADD: Op = x(63, 31);
pub const FNMADDS: Op = x(59, 31);
pub const FNMSUB: Op = x(63, 30);
pub const FNMSUBS: Op = x(59, 30);
pub const FRSP: Op = x(63, 12);
pub const FCTID: Op = x(63, 814);
pub const FCTIDZ: Op = x(63, 815);
pub const FCTIDU: Op = x(63, 942);
pub const FCTIDUZ: Op = x(63, 943);
pub const FCTIW: Op = x(63, 14);
pub const FCTIWZ: Op = x(63, 15);
pub const FCTIWU: Op = x(63, 142);
pub const FCTIWUZ: Op = x(63, 143);
pub const FCFID: Op = x(63, 846);
pub const FCFIDU: Op = x(63, 974);
pub const FCFIDS: Op = x(59, 846);
pub const FCFIDUS: Op = x(59, 974);
pub const FRIN: Op = x(63, 392);
pub const FRIZ: Op = x(63, 424);
pub const FRIP: Op = x(63, 456);
pub const FRIM: Op = x(63, 488);
pub const FCMPU: Op = x(63, 0);
pub const FCMPO: Op = x(63, 32);
pub const FSEL: Op = x(63, 23);
pub const MFFS: Op = from_status(0);
pub const MFFSCE: Op = from_status(1);
pub const MFFSCDRN: Op = from_status(20);
pub const MFFSCDRNI: Op = from_status(21);
pub const MFFSCRN: Op = from_status(22);
pub const MFFSCRNI: Op = from_status(23);
pub const MFFSL: Op = from_status(24);
pub const MCRFS: Op = x(63, 64);
pub const MTFSFI: Op = x(63, 134);
pub const MTFSF: Op = x(63, 711);
pub const MTFSB0: Op = x(63, 70);
pub const MTFSB1: Op = x(63, 38);

/// Build a checked register operand for f0..f31.
pub fn fpr(index: u8) -> Result<Operand<'static>> {
    if index >= 32 {
        return Err(Error::Operand);
    }
    Ok(Reg(FPR + index as u16))
}
pub(super) fn f(field: u32) -> Operand<'static> {
    Reg(FPR + (field & 31) as u16)
}

pub(super) fn indexed(w: u32) -> bool {
    matches!(
        Op(w & 0xfc00_07fe),
        LFSX | LFSUX
            | LFDX
            | LFDUX
            | STFSX
            | STFSUX
            | STFDX
            | STFDUX
            | LFDPX
            | LFIWAX
            | LFIWZX
            | STFDPX
            | STFIWX
    )
}

pub(super) fn storage(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let index = w >> 26 == 31;
    let op = Op(if index {
        w & 0xfc00_07fe
    } else {
        w & 0xfc00_0000
    });
    let (name, width, load, update) = match op {
        LFS => ("lfs", 32, true, false),
        LFSU => ("lfsu", 32, true, true),
        LFD => ("lfd", 64, true, false),
        LFDU => ("lfdu", 64, true, true),
        STFS => ("stfs", 32, false, false),
        STFSU => ("stfsu", 32, false, true),
        STFD => ("stfd", 64, false, false),
        STFDU => ("stfdu", 64, false, true),
        LFDP | STFDP if w & 3 != 0 => return Err(Error::Unsupported),
        LFDP => ("lfdp", 128, true, false),
        STFDP => ("stfdp", 128, false, false),
        LFSX => ("lfsx", 32, true, false),
        LFSUX => ("lfsux", 32, true, true),
        LFDX => ("lfdx", 64, true, false),
        LFDUX => ("lfdux", 64, true, true),
        STFSX => ("stfsx", 32, false, false),
        STFSUX => ("stfsux", 32, false, true),
        STFDX => ("stfdx", 64, false, false),
        STFDUX => ("stfdux", 64, false, true),
        LFDPX => ("lfdpx", 128, true, false),
        STFDPX => ("stfdpx", 128, false, false),
        LFIWAX => ("lfiwax", 32, true, false),
        LFIWZX => ("lfiwzx", 32, true, false),
        STFIWX => ("stfiwx", 32, false, false),
        _ => return Err(Error::Unsupported),
    };
    let base = ((w >> 16) & 31) as u16;
    // The FPR and GPR banks are distinct. lfsu f3, 0(r3) is valid.
    if update && base == 0 || width == 128 && w >> 21 & 1 != 0 || index && w & 1 != 0 {
        return Err(Error::Invalid);
    }
    if update {
        i.modifiers |= WRITEBACK;
    }
    if base == 0 {
        i.modifiers |= ZERO_BASE;
    }
    let mem = if index {
        Memory {
            base,
            index: (w >> 11 & 31) as u16,
            scale: 1,
            width,
            ..Memory::default()
        }
    } else {
        displacement(w, width, width == 128)
    };
    transfer(i, name, op.0, f(w >> 21), mem, load);
    Ok(())
}

#[derive(Clone, Copy)]
enum Form {
    Unary,
    Binary,
    Multiply,
    Ternary,
    Compare,
    TestSqrt,
    From,
    FromImmediate(u32),
    ToField,
    ToFields,
    ToBit,
    ToCr,
}
use Form::*;

fn operation(w: u32) -> Op {
    let xo = w >> 1 & 1023;
    if matches!(xo & 31, 18 | 20..=26 | 28..=31) {
        Op(w & 0xfc00_003e) // A-form, FRC occupies bits 21..25.
    } else if xo == 583 {
        Op(w & 0xfc1f_07fe) // mffs family, sub-opcode in FRA.
    } else {
        Op(w & 0xfc00_07fe)
    }
}

fn describe(op: Op, rc: bool) -> Result<(Form, &'static str)> {
    let (form, plain, record) = match op {
        FMR => (Unary, "fmr", "fmr."),
        FNEG => (Unary, "fneg", "fneg."),
        FABS => (Unary, "fabs", "fabs."),
        FNABS => (Unary, "fnabs", "fnabs."),
        FCPSGN => (Binary, "fcpsgn", "fcpsgn."),
        FMRGEW => (Binary, "fmrgew", ""),
        FMRGOW => (Binary, "fmrgow", ""),
        FADD => (Binary, "fadd", "fadd."),
        FADDS => (Binary, "fadds", "fadds."),
        FSUB => (Binary, "fsub", "fsub."),
        FSUBS => (Binary, "fsubs", "fsubs."),
        FMUL => (Multiply, "fmul", "fmul."),
        FMULS => (Multiply, "fmuls", "fmuls."),
        FDIV => (Binary, "fdiv", "fdiv."),
        FDIVS => (Binary, "fdivs", "fdivs."),
        FSQRT => (Unary, "fsqrt", "fsqrt."),
        FSQRTS => (Unary, "fsqrts", "fsqrts."),
        FRE => (Unary, "fre", "fre."),
        FRES => (Unary, "fres", "fres."),
        FRSQRTE => (Unary, "frsqrte", "frsqrte."),
        FRSQRTES => (Unary, "frsqrtes", "frsqrtes."),
        FTDIV => (Compare, "ftdiv", ""),
        FTSQRT => (TestSqrt, "ftsqrt", ""),
        FMADD => (Ternary, "fmadd", "fmadd."),
        FMADDS => (Ternary, "fmadds", "fmadds."),
        FMSUB => (Ternary, "fmsub", "fmsub."),
        FMSUBS => (Ternary, "fmsubs", "fmsubs."),
        FNMADD => (Ternary, "fnmadd", "fnmadd."),
        FNMADDS => (Ternary, "fnmadds", "fnmadds."),
        FNMSUB => (Ternary, "fnmsub", "fnmsub."),
        FNMSUBS => (Ternary, "fnmsubs", "fnmsubs."),
        FRSP => (Unary, "frsp", "frsp."),
        FCTID => (Unary, "fctid", "fctid."),
        FCTIDZ => (Unary, "fctidz", "fctidz."),
        FCTIDU => (Unary, "fctidu", "fctidu."),
        FCTIDUZ => (Unary, "fctiduz", "fctiduz."),
        FCTIW => (Unary, "fctiw", "fctiw."),
        FCTIWZ => (Unary, "fctiwz", "fctiwz."),
        FCTIWU => (Unary, "fctiwu", "fctiwu."),
        FCTIWUZ => (Unary, "fctiwuz", "fctiwuz."),
        FCFID => (Unary, "fcfid", "fcfid."),
        FCFIDU => (Unary, "fcfidu", "fcfidu."),
        FCFIDS => (Unary, "fcfids", "fcfids."),
        FCFIDUS => (Unary, "fcfidus", "fcfidus."),
        FRIN => (Unary, "frin", "frin."),
        FRIZ => (Unary, "friz", "friz."),
        FRIP => (Unary, "frip", "frip."),
        FRIM => (Unary, "frim", "frim."),
        FCMPU => (Compare, "fcmpu", ""),
        FCMPO => (Compare, "fcmpo", ""),
        FSEL => (Ternary, "fsel", "fsel."),
        MFFS => (From, "mffs", "mffs."),
        MFFSCE => (From, "mffsce", ""),
        MFFSCDRN => (Unary, "mffscdrn", ""),
        MFFSCDRNI => (FromImmediate(3), "mffscdrni", ""),
        MFFSCRN => (Unary, "mffscrn", ""),
        MFFSCRNI => (FromImmediate(2), "mffscrni", ""),
        MFFSL => (From, "mffsl", ""),
        MCRFS => (ToCr, "mcrfs", ""),
        MTFSFI => (ToField, "mtfsfi", "mtfsfi."),
        MTFSF => (ToFields, "mtfsf", "mtfsf."),
        MTFSB0 => (ToBit, "mtfsb0", "mtfsb0."),
        MTFSB1 => (ToBit, "mtfsb1", "mtfsb1."),
        _ => return Err(Error::Unsupported),
    };
    if rc && record.is_empty() {
        return Err(Error::Invalid);
    }
    Ok((form, if rc { record } else { plain }))
}

pub(super) fn compute(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let op = operation(w);
    let rc = w & 1 != 0;
    let (form, name) = describe(op, rc)?;
    let code = op.0 | u32::from(rc);
    let t = f(w >> 21);
    let a = f(w >> 16);
    let b = f(w >> 11);
    let c = f(w >> 6);
    let bf = (w >> 23) & 7;
    let field = Imm(bf.into());
    let slot = (w >> 11) & 31;
    let reserved = match form {
        Unary => 0x001f_07c0,
        Binary => 0x0000_07c0,
        Multiply => 0x0000_f800,
        Ternary | ToFields => 0,
        Compare => 0x0060_0000,
        TestSqrt => 0x007f_0000,
        From => 0x0000_f800,
        FromImmediate(bits) => (31 >> bits) << (11 + bits),
        ToCr => 0x0063_f800,
        ToBit => 0x001f_f800,
        ToField => 0x007e_0800,
    };
    if w & !code & reserved != 0 {
        return Err(Error::Invalid);
    }
    match form {
        Unary => set(i, code, name, &[t, b], 2, 1),
        Binary => set(i, code, name, &[t, a, b], 6, 1),
        Multiply => set(i, code, name, &[t, a, c], 6, 1),
        Ternary => set(i, code, name, &[t, a, c, b], 14, 1),
        Compare => set(i, code, name, &[field, a, b], 6, 0),
        TestSqrt => set(i, code, name, &[field, b], 2, 0),
        From => set(i, code, name, &[t], 0, 1),
        FromImmediate(_) => set(i, code, name, &[t, Imm(slot.into())], 0, 1),
        ToCr => set(i, code, name, &[field, Imm((w >> 18 & 7).into())], 0, 0),
        ToBit => set(i, code, name, &[Imm((w >> 21 & 31).into())], 0, 0),
        ToField => set(
            i,
            code,
            name,
            &[field, Imm((slot >> 1).into()), Imm((w >> 16 & 1).into())],
            0,
            0,
        ),
        ToFields => set(
            i,
            code,
            name,
            &[
                Imm((w >> 17 & 255).into()),
                b,
                Imm((w >> 25 & 1).into()),
                Imm((w >> 16 & 1).into()),
            ],
            2,
            0,
        ),
    }
    if rc {
        i.modifiers |= RECORD;
        i.effects.written = CR1;
    } else if matches!(form, Compare | TestSqrt | ToCr) {
        i.effects.written = CR0 >> (bf * 4);
    }
    let flags = effects::status(op, i);
    if flags.fpscr_read != 0 {
        i.modifiers |= READ_FPSCR;
    }
    if flags.fpscr_written != 0 {
        i.modifiers |= WRITE_FPSCR;
    }
    Ok(())
}

#[cfg(feature = "encode")]
mod encode;
#[cfg(feature = "asm")]
pub use encode::assemble;
#[cfg(feature = "encode")]
pub(super) use encode::{reg, word};
