//! Legacy x87 ESC opcodes and WAIT. The ModRM.reg field is shared between
//! memory (groups 0–7) and register (groups 8–15) forms. Only fixed-register
//! opcodes consume the low ModRM bits as part of the instruction identity.
use super::*;
use forms::{Form, Slot};

pub(super) fn is_opcode(op: u16) -> bool {
    matches!(op, 0x9b | 0xd8..=0xdf)
}

// DB E5 (287XL) and DF E1 / DF E2 (387SL) are register-form escapes
// with a fixed ModRM byte. They have no long-mode interpretation here.
fn historical(op: u16, g: u8, rm: u8) -> bool {
    matches!((op, g, rm), (0xdb, 12, 5) | (0xdf, 12, 1 | 2))
}

pub(super) fn missing(p: Profile, f: Form) -> bool {
    (p.mode == 64 || p.extensions_hi & OLD_FPU == 0) && historical(f.op, f.g, f.subop)
}

pub(super) fn invalid_mode(i: &Instruction<'_>) -> bool {
    i.profile.mode == 64
        && historical(
            forms::key(i.code),
            ((i.code >> 10) & 15) as u8,
            ((i.code >> 27) & 7) as u8,
        )
}

const FLOAT: [&str; 8] = [
    "fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr",
];
const INTEGER: [&str; 8] = [
    "fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr",
];
const REVERSE: [&str; 8] = [
    "fadd", "fmul", "fcom", "fcomp", "fsubr", "fsub", "fdivr", "fdiv",
];
const POP: [&str; 8] = [
    "faddp", "fmulp", "fcomp", "fcompp", "fsubrp", "fsubp", "fdivrp", "fdivp",
];
const MOVE: [&str; 8] = [
    "fcmovb", "fcmove", "fcmovbe", "fcmovu", "fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu",
];
const CONSTANT: [&str; 7] = [
    "fld1", "fldl2t", "fldl2e", "fldpi", "fldlg2", "fldln2", "fldz",
];
const MATH: [&str; 16] = [
    "f2xm1", "fyl2x", "fptan", "fpatan", "fxtract", "fprem1", "fdecstp", "fincstp", "fprem",
    "fyl2xp1", "fsqrt", "fsincos", "frndint", "fscale", "fsin", "fcos",
];

/// Width is fixed by the opcode except for the environment and state records.
/// The caller strips 66h when overridden by REX.W. Zero denotes a reserved group.
pub(super) fn size(mode: u32, op: u16, g: u8, os: bool) -> u8 {
    let short = (mode == 16) ^ os;
    match (op, g) {
        (0x9b, _) => 1,
        (0xdf, 12) => 2,
        (_, 8..) => 10,
        (0xd8 | 0xda, _) => 4,
        (0xdc, _) => 8,
        (0xde, _) => 2,
        (0xd9, 0 | 2 | 3) | (0xdb, 0..=3) => 4,
        (0xd9, 4 | 6) => {
            if short {
                14
            } else {
                28
            }
        }
        (0xd9, 5 | 7) | (0xdd, 7) | (0xdf, 0..=3) => 2,
        (0xdb, 5 | 7) | (0xdf, 4 | 6) => 10,
        (0xdd, 0..=3) | (0xdf, 5 | 7) => 8,
        (0xdd, 4 | 6) => {
            if short {
                94
            } else {
                108
            }
        }
        _ => 0,
    }
}

fn memory_name(op: u16, g: u8) -> Result<&'static str> {
    Ok(match (op, g) {
        (0xd8 | 0xdc, _) => FLOAT[g as usize],
        (0xda | 0xde, _) => INTEGER[g as usize],
        (0xd9 | 0xdd, 0) | (0xdb, 5) => "fld",
        (0xd9 | 0xdd, 2) => "fst",
        (0xd9 | 0xdd, 3) | (0xdb, 7) => "fstp",
        (0xd9, 4) => "fldenv",
        (0xd9, 5) => "fldcw",
        (0xd9, 6) => "fnstenv",
        (0xd9, 7) => "fnstcw",
        (0xdb | 0xdf, 0) | (0xdf, 5) => "fild",
        (0xdb | 0xdd | 0xdf, 1) => "fisttp",
        (0xdb | 0xdf, 2) => "fist",
        (0xdb | 0xdf, 3) | (0xdf, 7) => "fistp",
        (0xdd, 4) => "frstor",
        (0xdd, 6) => "fnsave",
        (0xdd, 7) => "fnstsw",
        (0xdf, 4) => "fbld",
        (0xdf, 6) => "fbstp",
        _ => return Err(Error::Invalid),
    })
}

pub(super) fn form(op: u16, g: u8, s: u8, rm: u8) -> Result<Form> {
    use Slot::*;
    if op == 0x9b && g != forms::NONE || g >= 16 || rm >= 8 {
        return Err(Error::Operand);
    }
    let short = size(16, op, g, false);
    let long = size(32, op, g, false);
    if short == 0 {
        return Err(Error::Invalid);
    }
    if s != short && s != long {
        return Err(Error::Operand);
    }
    let st = Fixed(Register::ST0);
    let none = [Empty; 3];
    let one = [Stack, Empty, Empty];
    let top_first = [st, Stack, Empty];
    let top_second = [Stack, st, Empty];
    let group = usize::from(g & 7);
    let code = 0xc0 | (g & 7) << 3 | rm;
    let (name, slots) = match op {
        0x9b => ("wait", none),
        _ if g < 8 => (memory_name(op, g)?, [Rm(s), Empty, Empty]),
        0xd8 => (FLOAT[group], top_first),
        0xd9 => match code {
            0xc0..=0xc7 => ("fld", one),
            0xc8..=0xcf => ("fxch", top_first),
            0xd0 => ("fnop", none),
            0xd8..=0xdf => ("fstpnce", one),
            0xe0 => ("fchs", none),
            0xe1 => ("fabs", none),
            0xe4 => ("ftst", none),
            0xe5 => ("fxam", none),
            0xe8..=0xee => (CONSTANT[rm as usize], none),
            0xf0..=0xff => (MATH[(code & 15) as usize], none),
            _ => return Err(Error::Invalid),
        },
        0xda | 0xdb if group < 4 => (MOVE[group + usize::from(op == 0xdb) * 4], top_first),
        0xda if code == 0xe9 => ("fucompp", none),
        0xdb => match code {
            0xe0..=0xe4 => (
                ["fneni", "fndisi", "fnclex", "fninit", "fnsetpm"][rm as usize],
                none,
            ),
            0xe5 => ("frstpm", none),
            0xe8..=0xef => ("fucomi", top_first),
            0xf0..=0xf7 => ("fcomi", top_first),
            _ => return Err(Error::Invalid),
        },
        0xdc => (
            REVERSE[group],
            if matches!(group, 2 | 3) {
                top_first
            } else {
                top_second
            },
        ),
        0xdd => match group {
            0 => ("ffree", one),
            1 => ("fxch", top_first),
            2 => ("fst", one),
            3 => ("fstp", one),
            4 => ("fucom", top_first),
            5 => ("fucomp", top_first),
            _ => return Err(Error::Invalid),
        },
        0xde => match group {
            2 => ("fcomp", top_first),
            3 if rm == 1 => ("fcompp", none),
            3 => return Err(Error::Invalid),
            _ => (POP[group], top_second),
        },
        0xdf => match code {
            0xc0..=0xc7 => ("ffreep", one),
            0xc8..=0xcf => ("fxch", top_first),
            0xd0..=0xdf => ("fstp", one),
            0xe0 => ("fnstsw", [Fixed(Register::AX), Empty, Empty]),
            0xe1 => ("fnstdw", [Fixed(Register::AX), Empty, Empty]),
            0xe2 => ("fnstsg", [Fixed(Register::AX), Empty, Empty]),
            0xe8..=0xef => ("fucomip", top_first),
            0xf0..=0xf7 => ("fcomip", top_first),
            _ => return Err(Error::Invalid),
        },
        _ => return Err(Error::Invalid),
    };
    let subop = if g >= 8 && op != 0x9b && !slots.contains(&Stack) {
        rm
    } else {
        0
    };
    Ok(Form {
        op,
        g,
        size: s,
        subop,
        name,
        slots,
    })
}

pub(super) fn effects(i: &Instruction<'_>) -> Effects {
    let mut e = Effects {
        reads: (1u8 << i.operands().len()) - 1,
        ..Effects::default()
    };
    match i.mnemonic {
        // FFREE names a tag entry. It does not consume the register's value.
        "ffree" | "ffreep" => e.reads = 0,
        "fst" | "fstp" | "fstpnce" | "fist" | "fistp" | "fisttp" | "fbstp" | "fnstenv"
        | "fnstcw" | "fnsave" | "fnstsw" | "fnstdw" | "fnstsg" => {
            e.reads = 0;
            e.writes = 1;
        }
        "fcomi" | "fucomi" | "fcomip" | "fucomip" => {
            e.written = CF | PF | ZF;
            e.cleared = OF | SF | AF;
        }
        "fxch" => e.writes = 3,
        "fcmovb" | "fcmove" | "fcmovbe" | "fcmovu" | "fcmovnb" | "fcmovne" | "fcmovnbe"
        | "fcmovnu" => {
            e.writes = 1;
            e.read = [CF, ZF, CF | ZF, PF][(i.code as usize >> 10) & 3];
        }
        "fadd" | "fmul" | "fsub" | "fsubr" | "fdiv" | "fdivr" | "faddp" | "fmulp" | "fsubp"
        | "fsubrp" | "fdivp" | "fdivrp"
            if i.operands().len() == 2 =>
        {
            e.writes = 1
        }
        _ => {}
    }
    e
}

/// Effect on the x87 TOP pointer on successful execution, separate from VM stack counts.
/// Tag changes such as FFREE and exceptions are outside this model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum X87StackEffect {
    Unchanged,
    Push,
    ConditionalPush,
    Pop,
    PopTwice,
    IncrementTop,
    DecrementTop,
    Reset,
    Restore,
}

/// Report the implicit x87 stack movement. FPTAN and FSINCOS may leave TOP
/// unchanged for an out-of-range argument. WAIT is a separate instruction.
pub fn x87_stack(i: &Instruction<'_>) -> Option<X87StackEffect> {
    use X87StackEffect::*;
    if let Some(k) = cyrix_op(i) {
        return match k {
            CyrixOp::Ftstp => Some(Pop),
            CyrixOp::Frichop | CyrixOp::Frinear | CyrixOp::Frint2 => Some(Unchanged),
            _ => None,
        };
    }
    let op = (i.code & 0x3ff) as u16;
    if i.profile.target != Target::X86 || !is_opcode(op) {
        return None;
    }
    let f = form(
        op,
        ((i.code >> 10) & 15) as u8,
        forms::from_size_tag(((i.code >> 14) & 15) as u8),
        ((i.code >> 27) & 7) as u8,
    )
    .ok()?;
    if f.id(i.modifiers) != i.code || f.validate(i.profile, i.modifiers).is_err() {
        return None;
    }
    Some(match f.name {
        "fld" | "fild" | "fbld" | "fld1" | "fldl2t" | "fldl2e" | "fldpi" | "fldlg2" | "fldln2"
        | "fldz" | "fxtract" => Push,
        "fptan" | "fsincos" => ConditionalPush,
        "fcomp" | "fucomp" | "ficomp" | "fcomip" | "fucomip" | "fstp" | "fstpnce" | "fistp"
        | "fisttp" | "fbstp" | "ffreep" | "faddp" | "fmulp" | "fsubp" | "fsubrp" | "fdivp"
        | "fdivrp" | "fyl2x" | "fyl2xp1" | "fpatan" => Pop,
        "fcompp" | "fucompp" => PopTwice,
        "fincstp" => IncrementTop,
        "fdecstp" => DecrementTop,
        "fninit" | "fnsave" => Reset,
        "frstor" | "fldenv" => Restore,
        _ => Unchanged,
    })
}

/// Canonical x87 assembly operations. The discriminants store the preferred ESC
/// and ModRM bytes for selection. Use `Instruction.code` to preserve an exact form.
#[cfg(feature = "encode")]
#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum X87Op {
    Wait = 0x9b00,
    Fadd = 0xd8c0,
    Fmul = 0xd8c8,
    Fcom = 0xd8d0,
    Fcomp = 0xd8d8,
    Fsub = 0xd8e0,
    Fsubr = 0xd8e8,
    Fdiv = 0xd8f0,
    Fdivr = 0xd8f8,
    Fldenv = 0xd920,
    Fldcw = 0xd928,
    Fnstenv = 0xd930,
    Fnstcw = 0xd938,
    Fld = 0xd9c0,
    Fxch = 0xd9c8,
    Fnop = 0xd9d0,
    Fstpnce = 0xd9d8,
    Fchs = 0xd9e0,
    Fabs = 0xd9e1,
    Ftst = 0xd9e4,
    Fxam = 0xd9e5,
    Fld1 = 0xd9e8,
    Fldl2t = 0xd9e9,
    Fldl2e = 0xd9ea,
    Fldpi = 0xd9eb,
    Fldlg2 = 0xd9ec,
    Fldln2 = 0xd9ed,
    Fldz = 0xd9ee,
    F2xm1 = 0xd9f0,
    Fyl2x = 0xd9f1,
    Fptan = 0xd9f2,
    Fpatan = 0xd9f3,
    Fxtract = 0xd9f4,
    Fprem1 = 0xd9f5,
    Fdecstp = 0xd9f6,
    Fincstp = 0xd9f7,
    Fprem = 0xd9f8,
    Fyl2xp1 = 0xd9f9,
    Fsqrt = 0xd9fa,
    Fsincos = 0xd9fb,
    Frndint = 0xd9fc,
    Fscale = 0xd9fd,
    Fsin = 0xd9fe,
    Fcos = 0xd9ff,
    Fiadd = 0xda00,
    Fimul = 0xda08,
    Ficom = 0xda10,
    Ficomp = 0xda18,
    Fisub = 0xda20,
    Fisubr = 0xda28,
    Fidiv = 0xda30,
    Fidivr = 0xda38,
    Fcmovb = 0xdac0,
    Fcmove = 0xdac8,
    Fcmovbe = 0xdad0,
    Fcmovu = 0xdad8,
    Fucompp = 0xdae9,
    Fild = 0xdb00,
    Fisttp = 0xdb08,
    Fist = 0xdb10,
    Fistp = 0xdb18,
    Fcmovnb = 0xdbc0,
    Fcmovne = 0xdbc8,
    Fcmovnbe = 0xdbd0,
    Fcmovnu = 0xdbd8,
    Fneni = 0xdbe0,
    Fndisi = 0xdbe1,
    Fnclex = 0xdbe2,
    Fninit = 0xdbe3,
    Fnsetpm = 0xdbe4,
    /// Reset the coprocessor's protected-mode indication on the 287XL.
    Frstpm = 0xdbe5,
    Fucomi = 0xdbe8,
    Fcomi = 0xdbf0,
    Frstor = 0xdd20,
    Fnsave = 0xdd30,
    Ffree = 0xddc0,
    Fst = 0xddd0,
    Fstp = 0xddd8,
    Fucom = 0xdde0,
    Fucomp = 0xdde8,
    Faddp = 0xdec0,
    Fmulp = 0xdec8,
    Fcompp = 0xded9,
    Fsubrp = 0xdee0,
    Fsubp = 0xdee8,
    Fdivrp = 0xdef0,
    Fdivp = 0xdef8,
    Fbld = 0xdf20,
    Fbstp = 0xdf30,
    Ffreep = 0xdfc0,
    Fnstsw = 0xdfe0,
    /// Store the 387SL device word in AX.
    Fnstdw = 0xdfe1,
    /// Store the 387SL signature in AX.
    Fnstsg = 0xdfe2,
    Fucomip = 0xdfe8,
    Fcomip = 0xdff0,
}

#[cfg(feature = "encode")]
impl X87Op {
    /// Canonical x87 and WAIT names, including the three historic selectors
    /// gated by OLD_FPU. An entry does not imply availability on a profile.
    pub const ALL: [(Self, &'static str); 95] = [
        (Self::Wait, "wait"),
        (Self::Fadd, FLOAT[0]),
        (Self::Fmul, FLOAT[1]),
        (Self::Fcom, FLOAT[2]),
        (Self::Fcomp, FLOAT[3]),
        (Self::Fsub, FLOAT[4]),
        (Self::Fsubr, FLOAT[5]),
        (Self::Fdiv, FLOAT[6]),
        (Self::Fdivr, FLOAT[7]),
        (Self::Fldenv, "fldenv"),
        (Self::Fldcw, "fldcw"),
        (Self::Fnstenv, "fnstenv"),
        (Self::Fnstcw, "fnstcw"),
        (Self::Fld, "fld"),
        (Self::Fxch, "fxch"),
        (Self::Fnop, "fnop"),
        (Self::Fstpnce, "fstpnce"),
        (Self::Fchs, "fchs"),
        (Self::Fabs, "fabs"),
        (Self::Ftst, "ftst"),
        (Self::Fxam, "fxam"),
        (Self::Fld1, CONSTANT[0]),
        (Self::Fldl2t, CONSTANT[1]),
        (Self::Fldl2e, CONSTANT[2]),
        (Self::Fldpi, CONSTANT[3]),
        (Self::Fldlg2, CONSTANT[4]),
        (Self::Fldln2, CONSTANT[5]),
        (Self::Fldz, CONSTANT[6]),
        (Self::F2xm1, MATH[0]),
        (Self::Fyl2x, MATH[1]),
        (Self::Fptan, MATH[2]),
        (Self::Fpatan, MATH[3]),
        (Self::Fxtract, MATH[4]),
        (Self::Fprem1, MATH[5]),
        (Self::Fdecstp, MATH[6]),
        (Self::Fincstp, MATH[7]),
        (Self::Fprem, MATH[8]),
        (Self::Fyl2xp1, MATH[9]),
        (Self::Fsqrt, MATH[10]),
        (Self::Fsincos, MATH[11]),
        (Self::Frndint, MATH[12]),
        (Self::Fscale, MATH[13]),
        (Self::Fsin, MATH[14]),
        (Self::Fcos, MATH[15]),
        (Self::Fiadd, INTEGER[0]),
        (Self::Fimul, INTEGER[1]),
        (Self::Ficom, INTEGER[2]),
        (Self::Ficomp, INTEGER[3]),
        (Self::Fisub, INTEGER[4]),
        (Self::Fisubr, INTEGER[5]),
        (Self::Fidiv, INTEGER[6]),
        (Self::Fidivr, INTEGER[7]),
        (Self::Fcmovb, MOVE[0]),
        (Self::Fcmove, MOVE[1]),
        (Self::Fcmovbe, MOVE[2]),
        (Self::Fcmovu, MOVE[3]),
        (Self::Fucompp, "fucompp"),
        (Self::Fild, "fild"),
        (Self::Fisttp, "fisttp"),
        (Self::Fist, "fist"),
        (Self::Fistp, "fistp"),
        (Self::Fcmovnb, MOVE[4]),
        (Self::Fcmovne, MOVE[5]),
        (Self::Fcmovnbe, MOVE[6]),
        (Self::Fcmovnu, MOVE[7]),
        (Self::Fneni, "fneni"),
        (Self::Fndisi, "fndisi"),
        (Self::Fnclex, "fnclex"),
        (Self::Fninit, "fninit"),
        (Self::Fnsetpm, "fnsetpm"),
        (Self::Frstpm, "frstpm"),
        (Self::Fucomi, "fucomi"),
        (Self::Fcomi, "fcomi"),
        (Self::Frstor, "frstor"),
        (Self::Fnsave, "fnsave"),
        (Self::Ffree, "ffree"),
        (Self::Fst, "fst"),
        (Self::Fstp, "fstp"),
        (Self::Fucom, "fucom"),
        (Self::Fucomp, "fucomp"),
        (Self::Faddp, POP[0]),
        (Self::Fmulp, POP[1]),
        (Self::Fcompp, POP[3]),
        (Self::Fsubrp, POP[4]),
        (Self::Fsubp, POP[5]),
        (Self::Fdivrp, POP[6]),
        (Self::Fdivp, POP[7]),
        (Self::Fbld, "fbld"),
        (Self::Fbstp, "fbstp"),
        (Self::Ffreep, "ffreep"),
        (Self::Fnstsw, "fnstsw"),
        (Self::Fnstdw, "fnstdw"),
        (Self::Fnstsg, "fnstsg"),
        (Self::Fucomip, "fucomip"),
        (Self::Fcomip, "fcomip"),
    ];
}

/// Short Intel-order spellings accepted by the general assembler. Do not
/// turn operand-less FADD etc. into pop forms with different stack effects.
#[cfg(feature = "asm")]
pub(super) fn select(p: Profile, op: X87Op, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
    use X87Op::*;
    if args.is_empty() {
        match op {
            Faddp | Fmulp | Fsubrp | Fsubp | Fdivrp | Fdivp | Fxch | Fcom | Fcomp | Fucom
            | Fucomp => {
                return x87(p, op, &[Register::st(1)?.operand()]);
            }
            Fnstsw | Fnstdw | Fnstsg => return x87(p, op, &[Register::AX.operand()]),
            _ => {}
        }
    }
    x87(p, op, args)
}

/// Select by operation, register order and memory width in bits. Binary stack
/// operations also accept a single ST(i), with ST(0) filled in at its fixed position.
/// WAIT and a following non-waiting operation are constructed separately.
#[cfg(feature = "encode")]
pub fn x87(p: Profile, operation: X87Op, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
    use X87Op::*;
    let word = operation as u16;
    let mut op = word >> 8;
    let mr = word as u8;
    let mut g = (mr >> 3) & 7;
    if let [Operand::Mem(m)] = args {
        let bits = m.width;
        (op, g) = match operation {
            Fadd | Fmul | Fcom | Fcomp | Fsub | Fsubr | Fdiv | Fdivr => {
                (if bits == 32 { 0xd8 } else { 0xdc }, g)
            }
            Fiadd | Fimul | Ficom | Ficomp | Fisub | Fisubr | Fidiv | Fidivr => {
                (if bits == 16 { 0xde } else { 0xda }, g)
            }
            Fld if bits == 80 => (0xdb, 5),
            Fstp if bits == 80 => (0xdb, 7),
            Fld | Fst | Fstp => (if bits == 32 { 0xd9 } else { 0xdd }, g),
            Fild if bits == 64 => (0xdf, 5),
            Fistp if bits == 64 => (0xdf, 7),
            Fisttp if bits == 64 => (0xdd, 1),
            Fild | Fist | Fistp | Fisttp => (if bits == 16 { 0xdf } else { 0xdb }, g),
            Fnstsw => (0xdd, 7),
            Fldenv | Fldcw | Fnstenv | Fnstcw | Frstor | Fnsave | Fbld | Fbstp => (op, g),
            _ => return Err(Error::Operand),
        };
        let size = u8::try_from(bits / 8).map_err(|_| Error::Operand)?;
        return construct::make_with_subop(p, op, g, size, 0, args, 0);
    }
    if operation == Wait {
        return construct::make_with_subop(p, op, forms::NONE, 1, 0, args, 0);
    }
    if mr < 0xc0 {
        return Err(Error::Operand);
    }
    if op == 0xd8
        && !matches!(g, 2 | 3)
        && matches!(args,[Operand::Reg(id),_] if *id!=Register::ST0.id())
    {
        op = 0xdc;
        if g >= 4 {
            g ^= 1;
        }
    }
    g |= 8;
    let s = size(p.mode, op, g, false);
    let subop = mr & 7;
    let expanded;
    let operands = if let [operand @ Operand::Reg(_)] = args {
        let st = Register::ST0.operand();
        match form(op, g, s, subop)?.slots {
            [Slot::Fixed(Register::ST0), Slot::Stack, _] => {
                expanded = [st, *operand];
                &expanded[..]
            }
            [Slot::Stack, Slot::Fixed(Register::ST0), _] => {
                expanded = [*operand, st];
                &expanded[..]
            }
            _ => args,
        }
    } else {
        args
    };
    construct::make_with_subop(p, op, g, s, 0, operands, subop)
}
