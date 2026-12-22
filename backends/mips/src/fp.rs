//! Shared COP1 operand validation and register state. The microMIPS
//! decoder maps its fields to these semantic operations before validation.
use super::*;
mod registers;
pub use registers::{FpControl, FpEffects, fp_control, fp_effects};

/// View of the FPR named in an instruction. Double and Pair both hold
/// 64-bit values. Pair occupies the named even register and its successor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FpView {
    /// 32-bit word view of a single FPR.
    Word,
    /// 64-bit view of a single wide FPR (`FR=1`).
    Double,
    /// 64-bit view spanning an even-odd FPR pair (`FR=0`).
    Pair,
}

pub(super) fn fr1(p: Profile) -> bool {
    p.options & FP32 == 0 && (p.mode == 64 || p.options & (FP64 | R6) != 0)
}

/// Construct a checked scalar FPR operand ID for a given data width.
/// 32-bit values in FR=1 still use the Word view of their backing FPR.
pub fn fpr(p: Profile, index: u8, bits: u16) -> Result<u16> {
    check(p, 0)?;
    if p.options & (NO_FPU | MIPS16) != 0 {
        return Err(Error::Unsupported);
    }
    if index >= 32 || !matches!(bits, 32 | 64) {
        return Err(Error::Operand);
    }
    fp_id(p, index as u32, bits == 64).map_err(|e| {
        if e == Error::Invalid {
            Error::Operand
        } else {
            e
        }
    })
}

fn fp_id(p: Profile, reg: u32, double: bool) -> Result<u16> {
    let k = (reg & 31) as u16;
    Ok(if !double {
        32 + k
    } else if fr1(p) {
        64 + k
    } else if p.options & R6 != 0 {
        return Err(Error::Unsupported);
    } else if k & 1 == 0 {
        96 + k
    } else {
        // Odd pairs are architecturally unpredictable in this model.
        return Err(Error::Invalid);
    })
}

// A valid 64-bit-only operation still names an individual 64-bit FPR
// when the selected bank cannot execute it. Do not manufacture an even
// pair or change the profile stamped on the instruction.
fn bank(i: &mut Instruction<'_>, requires_wide: bool) -> Profile {
    let p = i.profile;
    if requires_wide && !fr1(p) {
        i.available = false;
        p.with_options((p.options & !FP32) | FP64)
    } else {
        p
    }
}

/// Extract the width class and first architectural FPR number.
pub fn fp_register(id: u16) -> Option<(FpView, u8)> {
    let view = match id {
        32..=63 => FpView::Word,
        64..=95 => FpView::Double,
        96..=127 if id & 1 == 0 => FpView::Pair,
        _ => return None,
    };
    Some((view, (id & 31) as u8))
}

/// Register ID for a pre-R6 floating-point condition code.
pub fn fcc(index: u8) -> Result<u16> {
    if index > 7 {
        Err(Error::Operand)
    } else {
        Ok(128 + u16::from(index))
    }
}
/// Return the architectural FCC number for an operand register ID.
pub const fn fcc_index(id: u16) -> Option<u8> {
    if id >= 128 && id <= 135 {
        Some((id - 128) as u8)
    } else {
        None
    }
}

/// FCC selector consumed or produced by a pre-R6 instruction. Release 6
/// compares use ordinary FPR operands instead.
pub fn fp_condition(i: &Instruction<'_>) -> Option<u8> {
    i.operands().iter().find_map(|op| match op {
        Reg(id) => fcc_index(*id),
        _ => None,
    })
}

fn condition(i: &mut Instruction<'_>, k: u32, write: bool) -> Operand<'static> {
    let cc = k & 7;
    if write {
        i.effects.written = 1 << cc
    } else {
        i.effects.read = 1 << cc
    }
    Reg(128 + cc as u16)
}

fn transfer(i: &mut Instruction<'_>, w: u32, kind: u32) -> Result<()> {
    if w & 0x7ff != 0 {
        return Err(Error::Invalid);
    }
    let p = i.profile;
    let from = kind < 4;
    let index = w >> 11 & 31;
    let second = match kind & 3 {
        1 if p.mode != 64 => return Err(Error::Unsupported),
        2 => {
            let control = fp_control(136 + index as u16).ok_or(Error::Unsupported)?;
            let rt = w >> 16 & 31;
            if !control.available(p, from, rt) {
                // A missing user-mode alias is different from a reserved
                // selector, wrong release, direction or nonzero source.
                let option = if p.options & R6 != 0 { FRE } else { UFR };
                if !control.available(p.with_options(p.options | option), from, rt) {
                    return Err(Error::Unsupported);
                }
                i.available = false;
            }
            if p.options & R6 == 0 && matches!(index, 25 | 31) {
                if from {
                    i.effects.read = 255
                } else {
                    i.effects.written = 255
                }
            }
            Reg(control.id())
        }
        _ => {
            let wide = kind & 3 != 0;
            Reg(fp_id(bank(i, wide && p.options & R6 != 0), index, wide)?)
        }
    };
    let name = [
        "mfc1", "dmfc1", "cfc1", "mfhc1", "mtc1", "dmtc1", "ctc1", "mthc1",
    ][kind as usize];
    // MTHC1 replaces just the high half, retaining the low word.
    set(
        i,
        w & 0xffe0_0000,
        name,
        &[g(w >> 16), second],
        if from {
            2
        } else if kind == 7 {
            3
        } else {
            1
        },
        if from { 1 } else { 2 },
    );
    Ok(())
}

fn branch(i: &mut Instruction<'_>, w: u32, kind: u32, r6: bool) -> Result<()> {
    let target = To(address(
        i.profile,
        i.ip.wrapping_add_signed(4 + sign(w, 16) * 4),
    ));
    if r6 {
        if !matches!(kind, 9 | 13) {
            return Err(Error::Unsupported);
        }
        let name = if kind == 9 { "bc1eqz" } else { "bc1nez" };
        // Only bit 0 is consumed. The producer may be CMP.S or CMP.D.
        let ft = Reg(fp_id(i.profile, w >> 16, false)?);
        set(i, w & 0xffe0_0000, name, &[ft, target], 1, 0);
    } else {
        if kind != 8 {
            return Err(Error::Unsupported);
        }
        let selector = condition(i, w >> 18, false);
        let key = w >> 16 & 3;
        if key & 2 != 0 {
            i.modifiers |= LIKELY
        }
        set(
            i,
            w & 0xffe3_0000,
            ["bc1f", "bc1t", "bc1fl", "bc1tl"][key as usize],
            &[selector, target],
            1,
            0,
        );
    }
    i.modifiers |= DELAYED;
    i.flow = Flow::Conditional;
    Ok(())
}

fn memory(i: &mut Instruction<'_>, w: u32, indexed: bool) -> Result<()> {
    let (name, code, ft, load, dbl, index) = if indexed {
        let key = w & 63;
        if !matches!(key, 0 | 1 | 5 | 8 | 9 | 13) {
            return Err(Error::Unsupported);
        }
        let load = key & 8 == 0;
        let (ft, unused) = if load {
            (w >> 6, w >> 11)
        } else {
            (w >> 11, w >> 6)
        };
        if unused & 31 != 0 {
            return Err(Error::Invalid);
        }
        let name = match key {
            5 => "luxc1",
            13 => "suxc1",
            _ => ["lwxc1", "ldxc1", "swxc1", "sdxc1"][((key >> 2 & 2) | key & 1) as usize],
        };
        (
            name,
            w & 0xfc00_003f,
            ft,
            load,
            key & 1 != 0,
            (w >> 16 & 31) as u16,
        )
    } else {
        let key = w >> 28 & 3;
        let name = ["lwc1", "ldc1", "swc1", "sdc1"][key as usize];
        (name, w & 0xfc00_0000, w >> 16, key < 2, key & 1 != 0, 0)
    };
    let wide = if indexed {
        matches!(w & 63, 5 | 13)
    } else {
        dbl && i.profile.options & R6 != 0
    };
    let f = Reg(fp_id(bank(i, wide), ft, dbl)?);
    let m = Memory {
        width: if dbl { 64 } else { 32 },
        base: (w >> 21 & 31) as u16,
        index,
        scale: u8::from(indexed),
        displacement: if indexed { 0 } else { sign(w, 16) },
        ..Memory::default()
    };
    set(
        i,
        code,
        name,
        &[f, Mem(m)],
        if load { 2 } else { 1 },
        if load { 1 } else { 2 },
    );
    Ok(())
}

fn extended(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let function = w & 63;
    if function == 15 {
        if w & 0x7c0 != 0 {
            return Err(Error::Invalid);
        }
        // PREFX requires the FPU but the five-bit hint replaces the
        // FPR field. There is no architectural data transfer.
        let addr = Mem(Memory {
            base: (w >> 21 & 31) as u16,
            index: (w >> 16 & 31) as u16,
            scale: 1,
            ..Memory::default()
        });
        set(
            i,
            0x4c00_000f,
            "prefx",
            &[Imm(u64::from(w >> 11 & 31)), addr],
            3,
            0,
        );
        return Ok(());
    }
    if matches!(function, 30 | 38 | 46 | 54 | 62) {
        return paired::extended(i, w);
    }
    if function < 32 {
        return memory(i, w, true);
    }
    if function & 6 != 0 {
        return Err(Error::Unsupported);
    }
    let f = |shift| fp_id(i.profile, w >> shift, function & 1 != 0).map(Reg);
    let args = [f(6)?, f(21)?, f(11)?, f(16)?];
    let name = [
        ["madd.s", "madd.d"],
        ["msub.s", "msub.d"],
        ["nmadd.s", "nmadd.d"],
        ["nmsub.s", "nmsub.d"],
    ][(function >> 3 & 3) as usize][(function & 1) as usize];
    set(i, w & 0xfc00_003f, name, &args, 14, 1);
    Ok(())
}

const LEGACY_COMPARE: [[&str; 2]; 16] = [
    ["c.f.s", "c.f.d"],
    ["c.un.s", "c.un.d"],
    ["c.eq.s", "c.eq.d"],
    ["c.ueq.s", "c.ueq.d"],
    ["c.olt.s", "c.olt.d"],
    ["c.ult.s", "c.ult.d"],
    ["c.ole.s", "c.ole.d"],
    ["c.ule.s", "c.ule.d"],
    ["c.sf.s", "c.sf.d"],
    ["c.ngle.s", "c.ngle.d"],
    ["c.seq.s", "c.seq.d"],
    ["c.ngl.s", "c.ngl.d"],
    ["c.lt.s", "c.lt.d"],
    ["c.nge.s", "c.nge.d"],
    ["c.le.s", "c.le.d"],
    ["c.ngt.s", "c.ngt.d"],
];
const R6_COMPARE: [[&str; 2]; 22] = [
    ["cmp.af.s", "cmp.af.d"],
    ["cmp.un.s", "cmp.un.d"],
    ["cmp.eq.s", "cmp.eq.d"],
    ["cmp.ueq.s", "cmp.ueq.d"],
    ["cmp.lt.s", "cmp.lt.d"],
    ["cmp.ult.s", "cmp.ult.d"],
    ["cmp.le.s", "cmp.le.d"],
    ["cmp.ule.s", "cmp.ule.d"],
    ["cmp.saf.s", "cmp.saf.d"],
    ["cmp.sun.s", "cmp.sun.d"],
    ["cmp.seq.s", "cmp.seq.d"],
    ["cmp.sueq.s", "cmp.sueq.d"],
    ["cmp.slt.s", "cmp.slt.d"],
    ["cmp.sult.s", "cmp.sult.d"],
    ["cmp.sle.s", "cmp.sle.d"],
    ["cmp.sule.s", "cmp.sule.d"],
    ["cmp.or.s", "cmp.or.d"],
    ["cmp.une.s", "cmp.une.d"],
    ["cmp.ne.s", "cmp.ne.d"],
    ["cmp.sor.s", "cmp.sor.d"],
    ["cmp.sune.s", "cmp.sune.d"],
    ["cmp.sne.s", "cmp.sne.d"],
];

// Table 3.9 of the R6 ISA manual. Bit four selects a negated predicate.
// Only three relations are assigned in each half of this alternate space.
fn r6_compare(predicate: u32) -> Option<[&'static str; 2]> {
    let index = match predicate {
        0..=15 => predicate,
        17..=19 => predicate - 1,
        25..=27 => predicate - 6,
        _ => return None,
    };
    Some(R6_COMPARE[index as usize])
}

fn operation(i: &mut Instruction<'_>, w: u32, fmt: u32, r6: bool) -> Result<()> {
    let function = w & 63;
    let code = w & 0xffe0_003f;
    let dbl = fmt & 1 != 0;
    // Format 20 is also CMP.*.S on R6, where 8..11 are predicates.
    let long = fmt == 21 || function == 37 || fmt < 20 && matches!(function, 8..=11);
    let p = bank(i, long || r6 && (dbl || function == 33));
    let kind = dbl as usize;
    let operand = |bits| fp_id(p, bits, dbl).map(Reg);
    let fs = operand(w >> 11)?;
    let ft = w >> 16 & 31;
    if r6 && fmt >= 20 && function < 32 {
        let name = r6_compare(function).ok_or(Error::Unsupported)?[kind];
        set(i, code, name, &[operand(w >> 6)?, fs, operand(ft)?], 6, 1);
        return Ok(());
    }
    if matches!(function, 32 | 33 | 36 | 37) {
        if ft != 0 {
            return Err(Error::Invalid);
        }
        let target = function - 16;
        if target == fmt || target >= 20 && fmt >= 20 {
            return Err(Error::Unsupported);
        }
        let name = match function {
            32 => ["", "cvt.s.d", "cvt.s.w", "cvt.s.l"],
            33 => ["cvt.d.s", "", "cvt.d.w", "cvt.d.l"],
            36 => ["cvt.w.s", "cvt.w.d", "", ""],
            _ => ["cvt.l.s", "cvt.l.d", "", ""],
        }[((fmt & 1) | (fmt >> 1 & 2)) as usize];
        let fd = Reg(fp_id(p, w >> 6, target & 1 != 0)?);
        set(i, code, name, &[fd, fs], 2, 1);
        return Ok(());
    }
    if fmt >= 20 {
        return Err(Error::Unsupported);
    }
    if function >= 48 && !r6 {
        if w & 0xc0 != 0 {
            return Err(Error::Invalid);
        }
        let cc = condition(i, w >> 8, true);
        let name = LEGACY_COMPARE[(function & 15) as usize][kind];
        set(i, code, name, &[cc, fs, operand(ft)?], 6, 1);
        return Ok(());
    }
    if matches!(function, 8..=15) {
        if ft != 0 {
            return Err(Error::Invalid);
        }
        let fd = Reg(fp_id(p, w >> 6, function < 12)?);
        let name = [
            ["round.l.s", "round.l.d"],
            ["trunc.l.s", "trunc.l.d"],
            ["ceil.l.s", "ceil.l.d"],
            ["floor.l.s", "floor.l.d"],
            ["round.w.s", "round.w.d"],
            ["trunc.w.s", "trunc.w.d"],
            ["ceil.w.s", "ceil.w.d"],
            ["floor.w.s", "floor.w.d"],
        ][(function - 8) as usize][kind];
        set(i, code, name, &[fd, fs], 2, 1);
        return Ok(());
    }
    let fd = operand(w >> 6)?;
    match function {
        0..=3 => {
            let name = [
                ["add.s", "add.d"],
                ["sub.s", "sub.d"],
                ["mul.s", "mul.d"],
                ["div.s", "div.d"],
            ][function as usize][kind];
            set(i, code, name, &[fd, fs, operand(ft)?], 6, 1);
        }
        4..=7 | 21 | 22 | 26 | 27 if function < 26 || r6 => {
            if ft != 0 {
                return Err(Error::Invalid);
            }
            let name = match function {
                4 => ["sqrt.s", "sqrt.d"],
                5 => ["abs.s", "abs.d"],
                6 => ["mov.s", "mov.d"],
                7 => ["neg.s", "neg.d"],
                21 => ["recip.s", "recip.d"],
                22 => ["rsqrt.s", "rsqrt.d"],
                26 => ["rint.s", "rint.d"],
                _ => ["class.s", "class.d"],
            }[kind];
            set(i, code, name, &[fd, fs], 2, 1);
        }
        17 if !r6 && ft & 2 == 0 => {
            let cc = condition(i, ft >> 2, false);
            let name = [["movf.s", "movf.d"], ["movt.s", "movt.d"]][(ft & 1) as usize][kind];
            set(i, code | w & 0x10000, name, &[fd, fs, cc], 6, 1);
            i.modifiers |= CONDITIONAL_WRITE;
        }
        18 | 19 if !r6 => {
            let name = [["movz.s", "movz.d"], ["movn.s", "movn.d"]][(function & 1) as usize][kind];
            set(i, code, name, &[fd, fs, g(ft)], 6, 1);
            i.modifiers |= CONDITIONAL_WRITE;
        }
        16 | 20 | 23..=25 | 28..=31 if r6 => {
            let name = match function {
                16 => ["sel.s", "sel.d"],
                20 => ["seleqz.s", "seleqz.d"],
                23 => ["selnez.s", "selnez.d"],
                24 => ["maddf.s", "maddf.d"],
                25 => ["msubf.s", "msubf.d"],
                28 => ["min.s", "min.d"],
                29 => ["mina.s", "mina.d"],
                30 => ["max.s", "max.d"],
                _ => ["maxa.s", "maxa.d"],
            }[kind];
            let reads = if matches!(function, 16 | 24 | 25) {
                7
            } else {
                6
            };
            set(i, code, name, &[fd, fs, operand(ft)?], reads, 1);
        }
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    i.available &= i.profile.options & NO_FPU == 0;
    let r6 = i.profile.options & R6 != 0;
    let kind = w >> 21 & 31;
    match w >> 26 {
        0 if !r6 && w & 0x0002_07ff == 1 => {
            let cc = condition(i, w >> 18, false);
            set(
                i,
                w & 0x10001,
                if w & 0x10000 != 0 { "movt" } else { "movf" },
                &[g(w >> 11), g(w >> 21), cc],
                6,
                1,
            );
            i.modifiers |= CONDITIONAL_WRITE;
            Ok(())
        }
        17 => match kind {
            0..=7 => transfer(i, w, kind),
            8 | 9 | 13 => branch(i, w, kind, r6),
            22 => paired::operation(i, w),
            16 if w & 63 == 38 => paired::operation(i, w),
            16 | 17 | 20 | 21 => operation(i, w, kind, r6),
            _ => Err(Error::Unsupported),
        },
        19 if !r6 => extended(i, w),
        49 | 53 | 57 | 61 => memory(i, w, false),
        _ => Err(Error::Unsupported),
    }
}

#[cfg(feature = "asm")]
pub use build::{
    FpBinary, FpFormat, FpTransfer, fp_binary, fp_branch, fp_compare, fp_convert, fp_from_code,
    fp_transfer,
};
mod paired;

#[cfg(feature = "asm")]
mod build {
    use super::*;

    /// Scalar formats. Word and Long describe fixed-point operands in FPRs.
    #[repr(u32)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FpFormat {
        /// Single-precision floating-point (`.s`).
        Single = 16,
        /// Double-precision floating-point (`.d`).
        Double = 17,
        /// 32-bit fixed-point integer (`.w`).
        Word = 20,
        /// 64-bit fixed-point integer (`.l`).
        Long = 21,
        /// Pre-R6 paired-single floating-point (`.ps`).
        PairedSingle = 22,
    }
    impl FpFormat {
        fn precision(self) -> Result<u32> {
            match self {
                Self::Single | Self::Double | Self::PairedSingle => Ok(self as u32),
                _ => Err(Error::Operand),
            }
        }
    }

    /// Binary floating-point arithmetic operations.
    #[repr(u32)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FpBinary {
        /// Addition (`add.*`).
        Add,
        /// Subtraction (`sub.*`).
        Sub,
        /// Multiplication (`mul.*`).
        Mul,
        /// Division (`div.*`).
        Div,
        /// Release 6 minimum (`min.*`).
        Min = 28,
        /// Release 6 minimum magnitude (`mina.*`).
        MinAbs,
        /// Release 6 maximum (`max.*`).
        Max,
        /// Release 6 maximum magnitude (`maxa.*`).
        MaxAbs,
    }

    fn reg(n: u8) -> Result<u32> {
        if n < 32 {
            Ok(u32::from(n))
        } else {
            Err(Error::Operand)
        }
    }

    fn build(p: Profile, ip: u64, word: u32, target: Option<u64>) -> Result<Instruction<'static>> {
        check(p, ip)?;
        if p.options & MIPS16 != 0 {
            return Err(Error::Profile);
        }
        let mut i = Instruction::new(p, ip, &[], 0, "");
        decode(&mut i, word)?;
        atomic::check_encoding(&i)?;
        if let Some(t) = target {
            i.operands[1] = To(t)
        }
        i.advance = 4;
        if p.options & MICROMIPS != 0 {
            return micro::cop1::typed(&i);
        }
        encode(&i, ip, &mut [0; 4])?;
        Ok(i)
    }

    /// Arithmetic on raw architectural FPR indices in the range 0..32.
    /// Minimum and maximum operations require Release 6.
    pub fn fp_binary(
        p: Profile,
        ip: u64,
        op: FpBinary,
        precision: FpFormat,
        fd: u8,
        fs: u8,
        ft: u8,
    ) -> Result<Instruction<'static>> {
        let word = 17 << 26
            | precision.precision()? << 21
            | reg(ft)? << 16
            | reg(fs)? << 11
            | reg(fd)? << 6
            | op as u32;
        build(p, ip, word, None)
    }

    /// Build CVT.destination.source from raw FPR indices.
    pub fn fp_convert(
        p: Profile,
        ip: u64,
        destination: FpFormat,
        source: FpFormat,
        fd: u8,
        fs: u8,
    ) -> Result<Instruction<'static>> {
        if matches!(source, FpFormat::PairedSingle) || matches!(destination, FpFormat::PairedSingle)
        {
            return Err(Error::Operand);
        }
        let word = 17 << 26
            | (source as u32) << 21
            | reg(fs)? << 11
            | reg(fd)? << 6
            | (destination as u32 + 16);
        build(p, ip, word, None)
    }

    /// Before R6, select predicates 0..=15 and dest FCC0..7, even only
    /// for the two consecutive paired-single condition codes. Release 6
    /// also permits 17..=19 and 25..=27 and names a destination FPR0..31.
    pub fn fp_compare(
        p: Profile,
        ip: u64,
        precision: FpFormat,
        predicate: u8,
        dest: u8,
        fs: u8,
        ft: u8,
    ) -> Result<Instruction<'static>> {
        if predicate > 15 && (p.options & R6 == 0 || r6_compare(predicate.into()).is_none()) {
            return Err(Error::Operand);
        }
        let fields = if p.options & R6 != 0 {
            4 << 21 | reg(dest)? << 6
        } else {
            fcc(dest)?;
            u32::from(dest) << 8 | 48
        };
        let word = 17 << 26
            | precision.precision()? << 21
            | reg(ft)? << 16
            | reg(fs)? << 11
            | fields
            | u32::from(predicate);
        build(p, ip, word, None)
    }

    /// Branch on an FCC index before Release 6 or bit zero of an FPR in
    /// Release 6. Only standard pre-R6 allows likely branches. Target is absolute.
    pub fn fp_branch(
        p: Profile,
        ip: u64,
        selector: u8,
        target: u64,
        if_true: bool,
        likely: bool,
    ) -> Result<Instruction<'static>> {
        let fields = if p.options & R6 != 0 {
            if likely {
                return Err(Error::Unsupported);
            }
            (if if_true { 13 } else { 9 }) << 21 | reg(selector)? << 16
        } else {
            fcc(selector)?;
            8 << 21 | u32::from(selector) << 18 | u32::from(likely) << 17 | u32::from(if_true) << 16
        };
        build(p, ip, 17 << 26 | fields, Some(target))
    }

    /// Word, doubleword, control or high-half transfers between GPRs
    /// and the FPU. The register number identifies an FPR or a control.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[repr(u32)]
    pub enum FpTransfer {
        /// Move word from FPR (`mfc1`).
        Mfc1,
        /// Move doubleword from FPR (`dmfc1`).
        Dmfc1,
        /// Move word from FPU control register (`cfc1`).
        Cfc1,
        /// Move high word from FPR (`mfhc1`).
        Mfhc1,
        /// Move word to FPR (`mtc1`).
        Mtc1,
        /// Move doubleword to FPR (`dmtc1`).
        Dmtc1,
        /// Move word to FPU control register (`ctc1`).
        Ctc1,
        /// Move high word to FPR (`mthc1`).
        Mthc1,
    }

    /// Supply architectural register numbers. For CFC1 and CTC1 pass
    /// the five-bit control number, e.g. `FpControl::Fcsr as u8`.
    pub fn fp_transfer(
        p: Profile,
        ip: u64,
        op: FpTransfer,
        rt: u8,
        fs: u8,
    ) -> Result<Instruction<'static>> {
        build(
            p,
            ip,
            17 << 26 | (op as u32) << 21 | reg(rt)? << 16 | reg(fs)? << 11,
            None,
        )
    }

    /// Rebuild any FP form with its public code and typed operands, detached
    /// from delay-slot context. This includes paired-single, control and
    /// memory forms, as well as FCC-dependent GPR moves.
    pub fn fp_from_code(
        p: Profile,
        ip: u64,
        code: u32,
        args: &[Operand<'_>],
    ) -> Result<Instruction<'static>> {
        check(p, ip)?;
        if p.options & MIPS16 != 0 {
            return Err(Error::Profile);
        }
        if args.len() > 4 || args.contains(&Operand::None) {
            return Err(Error::Operand);
        }
        if p.options & MICROMIPS != 0 {
            if !micro::cop1::matches(p, code) {
                return Err(Error::Operand);
            }
            return micro::from_code(p, ip, code, args);
        }
        let mut req = Instruction::new(p, ip, &[], code, "");
        req.operands[..args.len()].copy_from_slice(args);
        let raw = encoder::standard(&req, ip)?;
        let mut i = Instruction::new(p, ip, &[], 0, "");
        decode(&mut i, raw)?;
        atomic::check_encoding(&i)?;
        if i.code != code || i.operands != req.operands {
            return Err(Error::Operand);
        }
        i.advance = 4;
        Ok(i)
    }
}
