//! APX map 4 shares integer recipes with legacy encodings. Operations
//! with a different opcode or operand layout have their own normalized keys.
use super::*;
use forms::{Form, Slot};

pub(super) const JMPABS: u16 = 0x4a1;
pub(super) const CFCMOV: [&str; 16] = [
    "cfcmovo", "cfcmovno", "cfcmovb", "cfcmovae", "cfcmove", "cfcmovne", "cfcmovbe", "cfcmova",
    "cfcmovs", "cfcmovns", "cfcmovp", "cfcmovnp", "cfcmovl", "cfcmovge", "cfcmovle", "cfcmovg",
];
pub(super) const SETZU: [&str; 16] = [
    "setzuo", "setzuno", "setzub", "setzuae", "setzue", "setzune", "setzube", "setzua", "setzus",
    "setzuns", "setzup", "setzunp", "setzul", "setzuge", "setzule", "setzug",
];

/// JMPABS carries a complete absolute target even when relocated.
pub fn is_jmpabs(i: &Instruction<'_>) -> bool {
    i.profile.target == Target::X86 && forms::key(i.code) == JMPABS && i.modifiers & REX2 != 0
}
/// Intel APX 3.1.2.1, map-specific reserved rows, escapes and prefix bytes.
pub(super) fn reserved_rex2(op: u16) -> bool {
    matches!(op,0x0f|0x26|0x2e|0x36|0x3e|0x40..=0x4f|0x62|0x64..=0x67|0x70..=0x7f|
        0xa0..=0xaf|0xc4|0xc5|0xd5|0xe0..=0xef|0xf0|0xf2|0xf3|0x10f|0x130..=0x13f|0x180..=0x18f)
}
pub(super) fn custom(op: u16) -> bool {
    (0x400..0x600).contains(&op)
}
pub(super) fn legacy38(op: u16, mods: u64) -> bool {
    (0x400..0x500).contains(&op) && mods & APX_BITS == 0
}
// APX 6.1–6.2: even ND=NF=0 integer forms require the optional
// feature. ADCX, ADOX and the promoted BMI operations make the
// requirement conditional on actually using ND or NF.
pub(super) fn needs_nci(f: Form, mods: u64) -> bool {
    mods & EVEX != 0
        && !forms::stack_pair(f.op, f.g, mods)
        && (mods & (NF | NDD | ZU) != 0
            || f.op < 0x100
            || conditional(f.op)
            || matches!(
                f.op,
                0x424 | 0x42c | 0x488 | 0x4a5 | 0x4ad | 0x4af | 0x4f4 | 0x4f5
            ))
}
pub(super) const CMPXADD: [&str; 16] = [
    "cmpoxadd",
    "cmpnoxadd",
    "cmpbxadd",
    "cmpaexadd",
    "cmpexadd",
    "cmpnexadd",
    "cmpbexadd",
    "cmpaxadd",
    "cmpsxadd",
    "cmpnsxadd",
    "cmppxadd",
    "cmpnpxadd",
    "cmplxadd",
    "cmpgexadd",
    "cmplexadd",
    "cmpgxadd",
];
pub(super) fn scalar_vex(op: u16) -> bool {
    (0x500..0x600).contains(&op)
}
pub(super) const fn promoted_key(op: u16) -> Option<u16> {
    if matches!(op,0x390..=0x393|0x7e0..=0x7ef|0x7f2|0x7f3|0x7f5..=0x7f7|0xbf0) {
        Some(0x500 | (op & 255))
    } else {
        None
    }
}
/// Legacy 0F38 and APX map 4 use different opcode bytes and mandatory
/// prefixes. Normalize the pair before selecting slots, CPUID and effects.
/// F2/F3 select the operation even when 66 also selects an operand size.
pub(super) fn legacy38_key(byte: u8, os: bool, rep: u8) -> Option<(u16, u8)> {
    let b = u16::from(byte);
    Some(match (byte, rep, os) {
        (0x80..=0x82, 0, true) => (0x4f0 + (b - 0x80), 2), // INV*
        (0x8a | 0x8b, 0, _) => (0x400 | b, 0),             // MOVRS
        (0xf0 | 0xf1, 0 | 0xf3, _) => (0x460 + (b - 0xf0), 0), // MOVBE, F3 is forbidden
        (0xf0 | 0xf1, 0xf2, _) => (0x400 | b, 0),          // CRC32
        (0xf5, 0, true) => (0x465, 1),                     // WRUSS
        (0xf6, 0, _) => (0x466, u8::from(os)),             // WRSS / ADCX
        (0xf6, 0xf3, _) => (0x466, 2),                     // ADOX
        (0xf8, 0, true) => (0x4f8, 1),                     // MOVDIR64B
        (0xf8, 0xf3, _) => (0x4f8, 2),                     // ENQCMDS
        (0xf8, 0xf2, _) => (0x4f8, 3),                     // ENQCMD
        (0xf9, 0, false) => (0x4f9, 0),                    // MOVDIRI
        // RAO-INT uses all four mandatory prefix values, including in
        // 16-bit mode. Only W selects the width of the atomic update.
        (0xfc, 0, _) => (0x4fc, u8::from(os)),
        (0xfc, 0xf3, _) => (0x4fc, 2),
        (0xfc, 0xf2, _) => (0x4fc, 3),
        _ => return None,
    })
}
/// Check the corresponding legacy/VEX form exists. RORX already has
/// its own VEX key on map 0F3A. Requiring that key avoids two IDs for it.
pub(super) fn unpromoted(f: Form, mode: u32) -> bool {
    match (f.op, f.g) {
        (0x48a | 0x48b | 0x5e0..=0x5ef, _) => mode == 64,
        (0x4f0..=0x4f2, 2) => f.size == if mode == 64 { 8 } else { 4 },
        (0x460 | 0x461 | 0x465 | 0x466 | 0x4f0 | 0x4f1 | 0x4f8 | 0x4f9 | 0x4fc, _) => true,
        _ => scalar_vex(f.op) && f.op != 0x5f0,
    }
}
/// Operand-size override is a size selector only for scalable forms.
/// INV* use execution mode and MOVDIR64B / ENQCMD(S) use address size.
pub(super) fn legacy38_size(op: u16, g: u8, mode: u32, os: bool, w: bool, addr: u8) -> u8 {
    match (op, g) {
        (0x48a, _) => 1,
        (0x4f0..=0x4f2, 2) => {
            if mode == 64 {
                8
            } else {
                4
            }
        }
        (0x4f8, _) => addr / 8,
        (0x460 | 0x461 | 0x48b | 0x4f1, _) => forms::size(mode, op, g, os, w),
        _ => {
            if w {
                8
            } else {
                4
            }
        }
    }
}
#[cfg(feature = "encode")]
pub(super) fn legacy38_opcode(f: Form) -> u8 {
    match (f.op, f.g) {
        (0x460 | 0x461 | 0x465 | 0x466, _) => f.op as u8 + 0x90,
        (0x4f0..=0x4f2, 2) => f.op as u8 - 0x70,
        _ => f.op as u8,
    }
}
#[cfg(feature = "encode")]
pub(super) fn legacy38_prefix(f: Form, mode: u32) -> (bool, u8, bool) {
    let wide = f.size == 8;
    let os = !wide && ((mode == 16) != (f.size == 2));
    match (f.op, f.g) {
        (0x460 | 0x461 | 0x48b, _) => (os, 0, wide),
        (0x4f0..=0x4f2, 2) | (0x4f8, 1) => (true, 0, false),
        (0x4f0 | 0x4f1, 0) => (f.op == 0x4f1 && os, 0xf2, wide),
        (0x465 | 0x466, 1) => (true, 0, wide),
        (0x466, 2) => (false, 0xf3, wide),
        (0x4f8 | msr::REG, 2 | 3) => (false, if f.g == 2 { 0xf3 } else { 0xf2 }, false),
        (0x4fc, 0..=3) => (f.g == 1, [0, 0, 0xf3, 0xf2][usize::from(f.g)], wide),
        _ => (false, 0, wide),
    }
}
/// KMOVB/W use W0 for both mask and GPR variants. The D and Q
/// forms change pp and W when crossing between register classes.
pub(super) fn promoted_group(op: u16, pp: u8, w: bool, mr: u8) -> Result<u8> {
    match (op, pp, w) {
        (0x54b, 1, true) => Err(Error::Invalid), // KUNPCK has no W1.66 form
        (0x541..=0x54b | 0x598 | 0x599, 0 | 1, _) => Ok(0),
        (0x590 | 0x591, 0 | 1, _) | (0x592 | 0x593, 0 | 1, false) | (0x592 | 0x593, 3, _) => {
            Ok(u8::from(op == 0x590 && mr < 0xc0))
        }
        (0x5e0..=0x5ef, 1, _)
        | (0x5f0 | 0x5f6, 3, _)
        | (0x5f2, 0, _)
        | (0x5f5, 0 | 2 | 3, _)
        | (0x5f7, _, _) => Ok(pp),
        (0x5f3, 0, _) if matches!((mr >> 3) & 7, 1..=3) => Ok((mr >> 3) & 7),
        _ => Err(Error::Invalid),
    }
}
pub(super) const fn vector_gpr_rm(op: u16, pp: u8) -> bool {
    map1::gpr_rm(op, pp)
        || map56::gpr_rm(op, pp)
        || map3a::contains(op) && map3a::gpr_rm(op as u8)
        || matches!(op, 0x77a..=0x77c)
}
pub(super) fn conditional(op: u16) -> bool {
    matches!(op, 0x440..=0x44f)
}
pub(super) fn upper(op: u16, g: u8) -> bool {
    matches!(op, 0x69 | 0x6b) || conditional(op) && g == 4
}
pub(super) fn move_cc(op: u16, g: u8) -> bool {
    conditional(op) && g < 4
}
fn nd_allowed(op: u16, g: u8) -> bool {
    op <= 0x33 && op & 7 <= 3
        || matches!(op, 0x80 | 0x81 | 0x83) && g < 7
        || matches!(
            op,
            0xc0 | 0xc1 | 0xd0..=0xd3 | 0x424 | 0x42c | 0x4a5 | 0x4ad | 0x4af
        )
        || matches!(
            (op, g),
            (0xfe | 0xff, 0 | 1) | (0xf6 | 0xf7, 2 | 3) | (0x466, 1 | 2)
        )
}
pub(super) fn allowed(f: Form, mods: u64) -> Result<()> {
    let nf = mods & NF != 0;
    let nd = mods & NDD != 0;
    if custom(f.op) {
        if f.op == JMPABS || mods & EVEX == 0 {
            return Err(Error::Invalid);
        }
        if scalar_vex(f.op) {
            if nd || nf && !matches!((f.op, f.g), (0x5f2 | 0x5f3, _) | (0x5f5 | 0x5f7, 0)) {
                return Err(Error::Invalid);
            }
            return Ok(());
        }
        if conditional(f.op) {
            if nd != matches!(f.g, 2 | 3) || nf {
                return Err(Error::Invalid);
            }
            return Ok(());
        }
    }
    let ndd = nd_allowed(f.op, f.g);
    if !ndd
        && !custom(f.op)
        && !matches!(f.op, 0x69 | 0x6b)
        && !matches!((f.op, f.g), (0xf6 | 0xf7, 4..=7))
    {
        return Err(Error::Unsupported);
    }
    if nd && !ndd
        || nf
            && !matches!(
                f.name,
                "inc"
                    | "dec"
                    | "neg"
                    | "add"
                    | "sub"
                    | "and"
                    | "or"
                    | "xor"
                    | "sal"
                    | "shl"
                    | "shr"
                    | "sar"
                    | "rol"
                    | "ror"
                    | "shld"
                    | "shrd"
                    | "imul"
                    | "imulzu"
                    | "mul"
                    | "div"
                    | "idiv"
                    | "lzcnt"
                    | "tzcnt"
                    | "popcnt"
            )
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(super) fn requires(f: Form) -> u64 {
    match (f.op, f.g) {
        (0x460 | 0x461, _) => MOVBE,
        (0x465, _) | (0x466, 0) => CET_SS,
        (0x466, _) => ADX,
        (0x488, _) => POPCNT,
        (0x48a | 0x48b, _) => MOVRS,
        (0x4f0 | 0x4f1, 2) => VMX,
        (0x4f2, 2) => INVPCID,
        (0x4f0 | 0x4f1, _) => SSE42,
        (0x4f4, _) => BMI1,
        (0x4f5, _) => LZCNT,
        (0x4f8, 1) => MOVDIR64B,
        (0x4f8, _) => ENQCMD,
        (0x4f9, _) => MOVDIRI,
        (0x54a | 0x599, _) if f.size == 2 => AVX512DQ, // KADDW and KTESTW
        (0x541..=0x54b | 0x590..=0x593 | 0x598 | 0x599, _) => match f.size {
            1 => AVX512DQ,
            2 => AVX512F,
            _ => AVX512BW,
        },
        (0x5e0..=0x5ef, _) => CMPCCXADD,
        (0x5f2 | 0x5f3, _) | (0x5f7, 0) => BMI1,
        (0x5f0 | 0x5f5..=0x5f7, _) => BMI2,
        _ => 0,
    }
}
/// Extension fields select a GPR only for integer operand slots.
/// A high vector register or VSIB index does not require APX.
pub(super) fn egpr(ops: &[Operand<'_>]) -> bool {
    let high = |id| matches!(id,17..=32|49..=64|81..=96|113..=128);
    ops.iter().any(|arg| match arg {
        Operand::Reg(id) => high(*id),
        Operand::Mem(m) => high(m.base) || high(m.index),
        _ => false,
    })
}
/// Normalize map-4 opcode bytes before the ordinary embedded-register
/// canonicalization. Keep existing ALU, CCMP and stack keys unchanged.
pub(super) fn key(b: u16) -> u16 {
    match b {
        0x24
        | 0x2c
        | 0x40..=0x4f
        | 0x60
        | 0x61
        | 0x65
        | 0x66
        | 0x88
        | 0x8a
        | 0x8b
        | 0xa5
        | 0xad
        | 0xaf
        | 0xf0..=0xf2
        | 0xf4
        | 0xf5
        | 0xf8
        | 0xf9
        | 0xfc => 0x400 | b,
        _ => b,
    }
}
/// Conditional moves use the raw ND/NF combination to select four
/// distinct instructions. They never carry the flag-suppression modifier.
pub(super) fn group(op: u16, pp: u8, d: u8) -> Result<u8> {
    if conditional(op) {
        return match pp {
            0 | 1 => Ok(((d & 16) >> 3) | ((d & 4) >> 2)),
            3 => Ok(4),
            _ => Err(Error::Invalid),
        };
    }
    match (op, pp) {
        (0x4fc, 0..=3) => Ok(pp),
        (0x465, 1) | (0x466, 0..=2) | (0x4f8, 1..=3) | (0x4f0..=0x4f2, 2) => Ok(pp),
        (0x4f0 | 0x48a | 0x4f9, 0) => Ok(0),
        (
            0x424 | 0x42c | 0x460 | 0x461 | 0x488 | 0x48b | 0x4a5 | 0x4ad | 0x4af | 0x4f1 | 0x4f4
            | 0x4f5,
            0 | 1,
        ) => Ok(0),
        _ => Err(Error::Invalid),
    }
}
pub(super) fn size(op: u16, g: u8, pp: u8, w: bool, addr: u8) -> u8 {
    match (op, g) {
        (JMPABS, _) | (0x4f0..=0x4f2, 2) => 8,
        (0x4f8, _) => addr / 8,
        (0x440..=0x44f, 4) | (0x48a, _) => 1,
        (0x465 | 0x466 | 0x4f9 | 0x4fc, _) => {
            if w {
                8
            } else {
                4
            }
        }
        // KUNPCKBW/WD/DQ write twice their input mask width.
        (0x54b, _) => {
            if w {
                8
            } else if pp == 1 {
                2
            } else {
                4
            }
        }
        (0x541..=0x54a | 0x590..=0x593 | 0x598 | 0x599, _) => match (pp, w) {
            (1, false) => 1,
            (0, false) => 2,
            (1, true) | (3, false) => 4,
            _ => 8,
        },
        _ => {
            if w {
                8
            } else if pp == 1 && !scalar_vex(op) {
                2
            } else {
                4
            }
        }
    }
}
#[cfg(feature = "encode")]
pub(super) fn prefix(f: Form) -> (u8, bool) {
    match (f.op, f.g) {
        (0x440..=0x44f, 4) => (3, false),
        (0x465 | 0x466 | 0x4fc, _) => (f.g, f.size == 8),
        (0x4f0..=0x4f2, 2) | (0x4f8 | msr::REG | msr::USER | msr::SYSTEM, _) => (f.g, false),
        (0x592 | 0x593, _) if f.size >= 4 => (3, f.size == 8),
        (0x54b, _) => (u8::from(f.size == 2), f.size == 8),
        (0x541..=0x54a | 0x590..=0x593 | 0x598 | 0x599, _) => {
            (u8::from(matches!(f.size, 1 | 4)), f.size >= 4)
        }
        (0x5f3, _) => (0, f.size == 8),
        (0x5e0..=0x5f7, _) => (f.g, f.size == 8),
        _ => (u8::from(f.size == 2), f.size == 8),
    }
}
pub(super) fn form(op: u16, g: u8, size: u8, addr: u8, mods: u64) -> Result<Form> {
    use Slot::*;
    if let Some(kind) = MaskOp::from_key(op) {
        return kind.form(g, size, mods);
    }
    if op == JMPABS {
        // Usage needs the nominal slots for an unavailable record too.
        // Validation still rejects LOCK and checked emission rejects
        // either structural diagnostic bit.
        let nominal = mods & !(SEGMENT_MASK | INVALID_ENCODING);
        if size != 8
            || g != forms::NONE
            || !(nominal == REX2 || nominal == REX2 | LOCK | INVALID_LOCK)
        {
            return Err(Error::Invalid);
        }
        return Ok(Form {
            op,
            g,
            size,
            name: "jmpabs",
            slots: [AbsoluteTarget, Empty, Empty],
            subop: 0,
        });
    }
    let reg = Reg(size);
    let rm = Rm(size);
    let load = [reg, rm, Empty];
    let store = [rm, reg, Empty];
    let cc = usize::from(op & 15);
    let wide = matches!(size, 2 | 4 | 8);
    let big = matches!(size, 4 | 8);
    let (name, slots) = match (op, g) {
        (0x440..=0x44f, 0 | 3) if wide => (CFCMOV[cc], load),
        (0x440..=0x44f, 1) if wide => (CFCMOV[cc], store),
        (0x440..=0x44f, 2) if wide => (forms::CMOV[cc], load),
        (0x440..=0x44f, 4) if size == 1 => (
            if mods & ZU != 0 {
                SETZU[cc]
            } else {
                forms::SET[cc]
            },
            [rm, Empty, Empty],
        ),
        (0x424 | 0x42c | 0x4a5 | 0x4ad, 0) if wide => forms::double_shift(op, size),
        (0x460, 0) if wide => ("movbe", load),
        (0x461, 0) if wide => ("movbe", store),
        (0x465, 1) if big => (if size == 8 { "wrussq" } else { "wrussd" }, store),
        (0x466, 0) if big => (if size == 8 { "wrssq" } else { "wrssd" }, store),
        (0x466, 1) if big => ("adcx", load),
        (0x466, 2) if big => ("adox", load),
        (0x488, 0) if wide => ("popcnt", load),
        (0x48a, 0) if size == 1 => ("movrs", load),
        (0x48b, 0) if wide => ("movrs", load),
        (0x4af, 0) if wide => ("imul", load),
        (0x4f0..=0x4f2, 2) if size == 8 || size == 4 && mods & EVEX == 0 => (
            ["invept", "invvpid", "invpcid"][usize::from(op - 0x4f0)],
            [reg, Rm(16), Empty],
        ),
        (0x4f0, 0) if big => ("crc32", [reg, Rm(1), Empty]),
        (0x4f1, 0) if wide => ("crc32", [Reg(size.max(4)), rm, Empty]),
        (0x4f4, 0) if wide => ("tzcnt", load),
        (0x4f5, 0) if wide => ("lzcnt", load),
        (0x4f8, 1..=3) if size == addr / 8 => (
            ["movdir64b", "enqcmds", "enqcmd"][usize::from(g - 1)],
            [reg, Rm(64), Empty],
        ),
        (0x4f9, 0) if big => ("movdiri", store),
        (0x4fc, 0..=3) if big => (["aadd", "aand", "axor", "aor"][usize::from(g)], store),
        (0x590..=0x593, _) if matches!(size, 1 | 2 | 4 | 8) => {
            let slots = match (op, g) {
                (0x590, 0) => [Mask, RmMask, Empty],
                (0x590, 1) => [Mask, rm, Empty],
                (0x591, 0) => [rm, Mask, Empty],
                (0x592, 0) => [Mask, Rm(size.max(4)), Empty],
                (0x593, 0) => [Reg(size.max(4)), RmMask, Empty],
                _ => return Err(Error::Operand),
            };
            (
                ["kmovb", "kmovw", "kmovd", "kmovq"][size.trailing_zeros() as usize],
                slots,
            )
        }
        (0x5e0..=0x5ef, 1) if big => (CMPXADD[cc], [rm, reg, VSource]),
        (0x5f0, 3) if big => ("rorx", [reg, rm, Unsigned(1)]),
        (0x5f2, 0) if big => ("andn", [reg, VSource, rm]),
        (0x5f3, 1..=3) if big => (
            ["blsr", "blsmsk", "blsi"][usize::from(g - 1)],
            [VSource, rm, Empty],
        ),
        (0x5f5, 0) if big => ("bzhi", [reg, rm, VSource]),
        (0x5f5, 2 | 3) if big => (if g == 2 { "pext" } else { "pdep" }, [reg, VSource, rm]),
        (0x5f6, 3) if big => ("mulx", [reg, VSource, rm]),
        (0x5f7, 0..=3) if big => (
            ["bextr", "shlx", "sarx", "shrx"][usize::from(g)],
            [reg, rm, VSource],
        ),
        _ => return Err(Error::Operand),
    };
    Ok(Form {
        op,
        g,
        size,
        name,
        slots,
        subop: u8::from(mods & ZU != 0),
    })
}
pub(super) fn movbe_rep(op: u16, mods: u64) -> bool {
    matches!(op, 0x460 | 0x461) && mods & (EVEX | HINT_F3) == HINT_F3
}
pub(super) fn movbe_register(op: u16, i: &Instruction<'_>) -> bool {
    // APX additionally provides register-register MOVBE.
    matches!(op, 0x460 | 0x461)
        && i.modifiers & EVEX == 0
        && !i.operands().iter().any(|a| matches!(a, Operand::Mem(_)))
}
pub(super) fn memory_required(f: Form) -> bool {
    matches!(
        (f.op, f.g),
        (
            0x465 | 0x48a | 0x48b | 0x4f8 | 0x4f9 | 0x4fc | 0x591 | 0x5e0..=0x5ef,
            _
        ) | (0x590, 1)
            | (0x466, 0)
            | (0x4f0..=0x4f2, 2)
    )
}

/// Refine APX CMOVcc/CFCMOVcc explicit accesses with known incoming flags.
/// On a false condition only ordinary CMOVcc reads a memory source.
pub fn conditional_move_effects(i: &Instruction<'_>, rflags: u32) -> Option<Effects> {
    let op = forms::key(i.code);
    let g = ((i.code >> 10) & 15) as u8;
    if i.profile.target != Target::X86 || !move_cc(op, g) || i.modifiers & EVEX == 0 {
        return None;
    }
    let taken = Condition::ALL[(op & 15) as usize].test(rflags);
    let mut e = Effects {
        read: condition_reads(op as u8),
        writes: 1,
        ..Effects::default()
    };
    if g >= 2 {
        e.reads = if taken {
            4
        } else if g == 2 && matches!(i.operands[2], Operand::Mem(_)) {
            6
        } else {
            2
        };
    } else if taken {
        e.reads = 2;
    } else if matches!(i.operands[0], Operand::Mem(_)) {
        e.writes = 0;
    }
    Some(e)
}

/// JMPABS (REX2 A1 with a 64-bit immediate): jump to the absolute address
/// `target`, which relocation keeps unless rebound. Requires 64-bit mode and
/// [`APX`]; another profile returns an error.
#[cfg(feature = "encode")]
pub fn jmpabs(p: Profile, target: u64) -> Result<Instruction<'static>> {
    construct::make(p, JMPABS, forms::NONE, 8, REX2, &[Operand::Target(target)])
}
/// CFCMOVcc (EVEX map 4 40+cc): two-operand conditional move that suppresses
/// memory faults when `cc` is false. A memory `src` selects the load form; a
/// register `src` selects the store form, whose `dst` can be memory. The
/// operation size is that of `dst`: 16, 32 or 64 bits. On a false condition no
/// memory is accessed and a register destination receives zero. Requires
/// [`APX`] in 64-bit mode.
#[cfg(feature = "encode")]
pub fn cfcmov(
    p: Profile,
    cc: Condition,
    dst: Operand<'_>,
    src: Operand<'_>,
) -> Result<Instruction<'static>> {
    let g = u8::from(!matches!(src, Operand::Mem(_)));
    construct::make(
        p,
        0x440 + cc as u16,
        g,
        construct::size_of(dst)?,
        EVEX,
        &[dst, src],
    )
}
/// Three-operand CMOVcc or CFCMOVcc (EVEX map 4 40+cc with ND): `dst`
/// receives `when_true` if `cc` holds and `when_false` otherwise.
/// `suppress_faults` selects CFCMOVcc, which skips a memory `when_true` on a
/// false condition; CMOVcc still reads it. The size is that of `dst`. Requires
/// [`APX`] in 64-bit mode.
#[cfg(feature = "encode")]
pub fn cmov_ndd(
    p: Profile,
    cc: Condition,
    dst: Register,
    when_false: Register,
    when_true: Operand<'_>,
    suppress_faults: bool,
) -> Result<Instruction<'static>> {
    construct::make(
        p,
        0x440 + cc as u16,
        2 + u8::from(suppress_faults),
        (dst.bits() / 8) as u8,
        EVEX | NDD,
        &[dst.into(), when_false.into(), when_true],
    )
}
/// SETZUcc (EVEX map 4 F2 40+cc with ZU): set the byte `dst` to 1 if `cc`
/// holds, else 0. A register destination also has bits 63–8 zeroed. Requires
/// [`APX`] in 64-bit mode.
#[cfg(feature = "encode")]
pub fn setzu(p: Profile, cc: Condition, dst: Operand<'_>) -> Result<Instruction<'static>> {
    construct::make(p, 0x440 + cc as u16, 4, 1, EVEX | ZU, &[dst])
}
