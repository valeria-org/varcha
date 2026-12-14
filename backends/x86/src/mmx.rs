//! Legacy MMX, including SSE and SSSE3 instructions operating on MM registers.
//! The map and opcode are shared with packed XMM forms. Size 8 distinguishes
//! the MMX register class and the group holds pp, REX.W or a shift extension.
use super::*;
use forms::{Form, Slot};

pub(super) fn contains(op: u16, g: u8, size: u8) -> bool {
    size == 8 && g < forms::NONE && matches!(op, 0x200..=0x2ff | 0x600..=0x6ff)
}

pub(super) fn map38(op: u16) -> bool {
    matches!(op, 0x600..=0x60b | 0x61c..=0x61e)
}

const fn packed(b: u8) -> bool {
    matches!(
        b,
        0x60..=0x6b | 0x74..=0x76 | 0xd1..=0xd5 | 0xd8..=0xe5
            | 0xe8..=0xef | 0xf1..=0xf6 | 0xf8..=0xfe
    )
}

/// A packed-integer opcode without a mandatory prefix selects its MMX form.
/// For CVT* 66 selects double precision. F2/F3 D6 bridge MMX and XMM.
pub(super) const fn group(b: u8, os: bool, w: bool, rep: u8) -> Option<u8> {
    match (b, os, rep) {
        (0x2a | 0x2c | 0x2d, _, 0) => Some(os as u8),
        (0xd6, _, 0xf3) => Some(2),
        (0xd6, _, 0xf2) => Some(3),
        (0x6e | 0x7e | 0xc4 | 0xc5 | 0xd7, false, 0) => Some((w as u8) << 2),
        (0x6f..=0x73 | 0x77 | 0x7f | 0xe7 | 0xf7, false, 0) => Some(0),
        (_, false, 0) if packed(b) => Some(0),
        _ => None,
    }
}
pub(super) fn shift(op: u16) -> bool {
    matches!(op, 0x271..=0x273)
}
pub(super) fn wide(f: Form) -> bool {
    f.g == 4 && !shift(f.op)
}

pub(super) fn form(op: u16, g: u8) -> Result<Form> {
    use Slot::*;
    let pair = [Mmx, RmMmx, Empty];
    let gpr = if g == 4 { 8 } else { 4 };
    let (name, slots) = match (op, g) {
        (0x22a, 0 | 1) => (
            if g == 0 { "cvtpi2ps" } else { "cvtpi2pd" },
            [Reg(16), RmMmx, Empty],
        ),
        (0x22c | 0x22d, 0 | 1) => {
            let row = if op == 0x22c {
                ["cvttps2pi", "cvttpd2pi"]
            } else {
                ["cvtps2pi", "cvtpd2pi"]
            };
            (row[g as usize], [Mmx, Rm(16), Empty])
        }
        (0x263, 0) => ("packsswb", pair),
        (0x26e, 0 | 4) => (if g == 0 { "movd" } else { "movq" }, [Mmx, Rm(gpr), Empty]),
        (0x27e, 0 | 4) => (if g == 0 { "movd" } else { "movq" }, [Rm(gpr), Mmx, Empty]),
        (0x26f, 0) => ("movq", pair),
        (0x27f, 0) => ("movq", [RmMmx, Mmx, Empty]),
        (0x270, 0) => ("pshufw", [Mmx, RmMmx, Unsigned(1)]),
        (0x271..=0x273, _) => {
            let shift = match g {
                2 => 0x2d1,
                4 if op != 0x273 => 0x2e1,
                6 => 0x2f1,
                _ => return Err(Error::Invalid),
            };
            let name = vector::recipe(shift + (op - 0x271), 1, 16)?.name;
            (name, [RmMmx, Unsigned(1), Empty])
        }
        (0x277, 0) => ("emms", [Empty; 3]),
        (0x2c4, 0 | 4) => ("pinsrw", [Mmx, Rm(gpr), Unsigned(1)]),
        (0x2c5, 0 | 4) => ("pextrw", [Reg(gpr), RmMmx, Unsigned(1)]),
        (0x2d6, 2) => ("movq2dq", [Reg(16), RmMmx, Empty]),
        (0x2d6, 3) => ("movdq2q", [Mmx, Rm(16), Empty]),
        (0x2d7, 0 | 4) => ("pmovmskb", [Reg(gpr), RmMmx, Empty]),
        (0x2e7, 0) => ("movntq", [RmMmx, Mmx, Empty]),
        (0x2f7, 0) => ("maskmovq", [StringMem(7), Mmx, RmMmx]),
        (0x200..=0x2ff, 0) if packed(op as u8) => (vector::recipe(op, 1, 16)?.name, pair),
        (_, 0) if map38(op) => (map38::form(op, 1, 16)?.name, pair),
        _ => return Err(Error::Operand),
    };
    Ok(Form {
        op,
        g,
        size: 8,
        name,
        slots,
        subop: 0,
    })
}

pub(super) fn validate(f: Form, p: Profile, mods: u64) -> Result<()> {
    if mods & (LOCK | EVEX | NF | NDD) != 0
        || p.mode != 64 && wide(f)
        || mods & REX2 != 0 && (p.mode != 64 || map38(f.op))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn check_memory(f: Form, ops: &[Operand<'_>]) -> Result<()> {
    let bad = match f.op {
        0x271..=0x273 => !matches!(ops.first(), Some(Operand::Reg(_))),
        0x2c5 | 0x2d6 | 0x2d7 => !matches!(ops.get(1), Some(Operand::Reg(_))),
        0x2e7 => !matches!(ops.first(), Some(Operand::Mem(_))),
        0x2f7 => !matches!(ops.get(2), Some(Operand::Reg(_))),
        _ => false,
    };
    if bad || ops.iter().any(|arg| matches!(arg, Operand::Reg(165..=180))) {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn memory_size(f: Form, reg: u8) -> u8 {
    match (f.op, f.g) {
        (0x260..=0x262, _) => 4, // PUNPCKL* reads only the low doubleword
        (0x22c | 0x22d, 0) => 8, // two packed single-precision elements
        (0x2c4, _) => 2,
        _ => reg,
    }
}

pub(super) fn effects(i: &Instruction<'_>, op: u16, g: u8) -> Effects {
    let mut e = Effects::default();
    if op == 0x277 {
        return e;
    }
    e.writes = 1;
    e.reads = match (op, g) {
        (0x22a, 0) => 3, // CVTPI2PS preserves the upper half of the destination
        (
            0x22a
            | 0x22c
            | 0x22d
            | 0x26e
            | 0x26f
            | 0x27e
            | 0x27f
            | 0x2d6
            | 0x2d7
            | 0x2e7
            | 0x61c..=0x61e,
            _,
        ) => 2,
        (0x270 | 0x2c5 | 0x2f7, _) => 6,
        (0x2c4, _) => 7,
        // The register-register subtract and XOR zero idioms do not
        // depend on the input value. Re-evaluate this after edits.
        (0x2d8 | 0x2d9 | 0x2e8 | 0x2e9 | 0x2ef | 0x2f8..=0x2fb, _) if matches!(i.operands()[..], [Operand::Reg(a),Operand::Reg(b)] if a==b) => {
            0
        }
        _ => 3,
    };
    e
}

/// Typed selector for legacy 0F and 0F38 instructions using MM registers.
/// Construction chooses the operand direction, register class, W and the
/// immediate or variable-count shift form. Use `exact` for alternate encodings.
#[cfg(feature = "encode")]
#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MmxOp {
    /// CVTPI2PS (0F 2A): convert two dword integers from an MM register or memory
    /// to single precision in the low half of an XMM register, keeping its high half.
    Cvtpi2ps = 0x22a,
    /// CVTPI2PD (66 0F 2A): convert two dword integers from an MM register or memory
    /// to double precision in an XMM register.
    Cvtpi2pd = 0x122a,
    /// CVTTPS2PI (0F 2C): convert two single-precision values from an XMM register or
    /// 64-bit memory to dword integers in an MM register, truncating.
    Cvttps2pi = 0x22c,
    /// CVTTPD2PI (66 0F 2C): convert two double-precision values from an XMM register
    /// or 128-bit memory to dword integers in an MM register, truncating.
    Cvttpd2pi = 0x122c,
    /// CVTPS2PI (0F 2D): convert two single-precision values to dword integers in an
    /// MM register, rounding as MXCSR selects.
    Cvtps2pi = 0x22d,
    /// CVTPD2PI (66 0F 2D): convert two double-precision values to dword integers in
    /// an MM register, rounding as MXCSR selects.
    Cvtpd2pi = 0x122d,
    /// PUNPCKLBW (0F 60): interleave the low bytes of both operands. A memory source
    /// is 32 bits.
    Punpcklbw = 0x260,
    /// PUNPCKLWD (0F 61): interleave the low words of both operands. A memory source
    /// is 32 bits.
    Punpcklwd = 0x261,
    /// PUNPCKLDQ (0F 62): interleave the low dwords of both operands. A memory source
    /// is 32 bits.
    Punpckldq = 0x262,
    /// PACKSSWB (0F 63): pack signed words into bytes with signed saturation.
    Packsswb = 0x263,
    /// PCMPGTB (0F 64): compare signed bytes for greater than, giving a mask per byte.
    Pcmpgtb = 0x264,
    /// PCMPGTW (0F 65): compare signed words for greater than, giving a mask per word.
    Pcmpgtw = 0x265,
    /// PCMPGTD (0F 66): compare signed dwords for greater than, giving a mask per dword.
    Pcmpgtd = 0x266,
    /// PACKUSWB (0F 67): pack signed words into bytes with unsigned saturation.
    Packuswb = 0x267,
    /// PUNPCKHBW (0F 68): interleave the high bytes of both operands.
    Punpckhbw = 0x268,
    /// PUNPCKHWD (0F 69): interleave the high words of both operands.
    Punpckhwd = 0x269,
    /// PUNPCKHDQ (0F 6A): interleave the high dwords of both operands.
    Punpckhdq = 0x26a,
    /// PACKSSDW (0F 6B): pack signed dwords into words with signed saturation.
    Packssdw = 0x26b,
    /// MOVD (0F 6E into an MM register, 0F 7E out of one): move a dword between an MM
    /// register and a 32-bit general register or memory. Writing MM zero-extends.
    Movd = 0x26e,
    /// MOVQ: move a quadword. With a 64-bit general register, REX.W 0F 6E or 0F 7E
    /// (64-bit mode); otherwise 0F 6F, or 0F 7F for a memory destination.
    Movq = 0x26f,
    /// PSHUFW (0F 70 ib): copy the source words selected by the immediate's 2-bit
    /// fields.
    Pshufw = 0x270,
    /// PCMPEQB (0F 74): compare bytes for equality, giving a mask per byte.
    Pcmpeqb = 0x274,
    /// PCMPEQW (0F 75): compare words for equality, giving a mask per word.
    Pcmpeqw = 0x275,
    /// PCMPEQD (0F 76): compare dwords for equality, giving a mask per dword.
    Pcmpeqd = 0x276,
    /// EMMS (0F 77): empty the MMX state, marking every x87 register free. No
    /// operands.
    Emms = 0x277,
    /// PINSRW (0F C4 ib): insert the low word of a general register or 16-bit memory
    /// at the word position the immediate selects. A 64-bit register selects REX.W.
    Pinsrw = 0x2c4,
    /// PEXTRW (0F C5 ib): zero-extend the word the immediate selects into a general
    /// register. A 64-bit register selects REX.W.
    Pextrw = 0x2c5,
    /// PSRLW (0F D1, or 0F 71 /2 ib with an immediate count): shift words right
    /// logically.
    Psrlw = 0x2d1,
    /// PSRLD (0F D2, or 0F 72 /2 ib with an immediate count): shift dwords right
    /// logically.
    Psrld = 0x2d2,
    /// PSRLQ (0F D3, or 0F 73 /2 ib with an immediate count): shift the quadword right
    /// logically.
    Psrlq = 0x2d3,
    /// PADDQ (0F D4): add quadwords with wraparound.
    Paddq = 0x2d4,
    /// PMULLW (0F D5): multiply signed words, keeping the low 16 bits of each product.
    Pmullw = 0x2d5,
    /// MOVQ2DQ (F3 0F D6): copy an MM register to the low quadword of an XMM register,
    /// zeroing its high quadword.
    Movq2dq = 0x22d6,
    /// MOVDQ2Q (F2 0F D6): copy the low quadword of an XMM register to an MM register.
    Movdq2q = 0x32d6,
    /// PMOVMSKB (0F D7): gather the sign bit of each byte into a general register. A
    /// 64-bit register selects REX.W.
    Pmovmskb = 0x2d7,
    /// PSUBUSB (0F D8): subtract unsigned bytes with unsigned saturation.
    Psubusb = 0x2d8,
    /// PSUBUSW (0F D9): subtract unsigned words with unsigned saturation.
    Psubusw = 0x2d9,
    /// PMINUB (0F DA): minimum of unsigned bytes.
    Pminub = 0x2da,
    /// PAND (0F DB): bitwise AND.
    Pand = 0x2db,
    /// PADDUSB (0F DC): add unsigned bytes with unsigned saturation.
    Paddusb = 0x2dc,
    /// PADDUSW (0F DD): add unsigned words with unsigned saturation.
    Paddusw = 0x2dd,
    /// PMAXUB (0F DE): maximum of unsigned bytes.
    Pmaxub = 0x2de,
    /// PANDN (0F DF): AND the source with the complement of the destination.
    Pandn = 0x2df,
    /// PAVGB (0F E0): average unsigned bytes, rounding up.
    Pavgb = 0x2e0,
    /// PSRAW (0F E1, or 0F 71 /4 ib with an immediate count): shift words right
    /// arithmetically.
    Psraw = 0x2e1,
    /// PSRAD (0F E2, or 0F 72 /4 ib with an immediate count): shift dwords right
    /// arithmetically.
    Psrad = 0x2e2,
    /// PAVGW (0F E3): average unsigned words, rounding up.
    Pavgw = 0x2e3,
    /// PMULHUW (0F E4): multiply unsigned words, keeping the high 16 bits of each
    /// product.
    Pmulhuw = 0x2e4,
    /// PMULHW (0F E5): multiply signed words, keeping the high 16 bits of each product.
    Pmulhw = 0x2e5,
    /// MOVNTQ (0F E7): store an MM register to 64-bit memory with a non-temporal hint.
    Movntq = 0x2e7,
    /// PSUBSB (0F E8): subtract signed bytes with signed saturation.
    Psubsb = 0x2e8,
    /// PSUBSW (0F E9): subtract signed words with signed saturation.
    Psubsw = 0x2e9,
    /// PMINSW (0F EA): minimum of signed words.
    Pminsw = 0x2ea,
    /// POR (0F EB): bitwise OR.
    Por = 0x2eb,
    /// PADDSB (0F EC): add signed bytes with signed saturation.
    Paddsb = 0x2ec,
    /// PADDSW (0F ED): add signed words with signed saturation.
    Paddsw = 0x2ed,
    /// PMAXSW (0F EE): maximum of signed words.
    Pmaxsw = 0x2ee,
    /// PXOR (0F EF): bitwise exclusive OR.
    Pxor = 0x2ef,
    /// PSLLW (0F F1, or 0F 71 /6 ib with an immediate count): shift words left.
    Psllw = 0x2f1,
    /// PSLLD (0F F2, or 0F 72 /6 ib with an immediate count): shift dwords left.
    Pslld = 0x2f2,
    /// PSLLQ (0F F3, or 0F 73 /6 ib with an immediate count): shift the quadword left.
    Psllq = 0x2f3,
    /// PMULUDQ (0F F4): multiply the low unsigned dwords into a quadword.
    Pmuludq = 0x2f4,
    /// PMADDWD (0F F5): multiply signed words and add adjacent products into dwords.
    Pmaddwd = 0x2f5,
    /// PSADBW (0F F6): sum the absolute differences of unsigned bytes into the low
    /// word, zeroing the rest.
    Psadbw = 0x2f6,
    /// MASKMOVQ (0F F7): store the bytes of the first MM register whose mask byte in
    /// the second has its sign bit set, to DS:DI, DS:EDI or DS:RDI.
    Maskmovq = 0x2f7,
    /// PSUBB (0F F8): subtract bytes with wraparound.
    Psubb = 0x2f8,
    /// PSUBW (0F F9): subtract words with wraparound.
    Psubw = 0x2f9,
    /// PSUBD (0F FA): subtract dwords with wraparound.
    Psubd = 0x2fa,
    /// PSUBQ (0F FB): subtract quadwords with wraparound.
    Psubq = 0x2fb,
    /// PADDB (0F FC): add bytes with wraparound.
    Paddb = 0x2fc,
    /// PADDW (0F FD): add words with wraparound.
    Paddw = 0x2fd,
    /// PADDD (0F FE): add dwords with wraparound.
    Paddd = 0x2fe,
    /// PSHUFB (0F 38 00): select destination bytes by the indices in the source,
    /// zeroing where an index has its high bit set. SSSE3.
    Pshufb = 0x600,
    /// PHADDW (0F 38 01): add adjacent word pairs with wraparound. SSSE3.
    Phaddw = 0x601,
    /// PHADDD (0F 38 02): add adjacent dword pairs with wraparound. SSSE3.
    Phaddd = 0x602,
    /// PHADDSW (0F 38 03): add adjacent signed word pairs with signed saturation.
    /// SSSE3.
    Phaddsw = 0x603,
    /// PMADDUBSW (0F 38 04): multiply unsigned destination bytes by signed source
    /// bytes and add adjacent products into words with signed saturation. SSSE3.
    Pmaddubsw = 0x604,
    /// PHSUBW (0F 38 05): subtract the odd word from the even word of each pair with
    /// wraparound. SSSE3.
    Phsubw = 0x605,
    /// PHSUBD (0F 38 06): subtract the odd dword from the even dword of each pair with
    /// wraparound. SSSE3.
    Phsubd = 0x606,
    /// PHSUBSW (0F 38 07): subtract the odd signed word from the even word of each pair
    /// with signed saturation. SSSE3.
    Phsubsw = 0x607,
    /// PSIGNB (0F 38 08): negate, zero or keep each destination byte as the source
    /// byte is negative, zero or positive. SSSE3.
    Psignb = 0x608,
    /// PSIGNW (0F 38 09): negate, zero or keep each destination word by the sign of
    /// the source word. SSSE3.
    Psignw = 0x609,
    /// PSIGND (0F 38 0A): negate, zero or keep each destination dword by the sign of
    /// the source dword. SSSE3.
    Psignd = 0x60a,
    /// PMULHRSW (0F 38 0B): multiply signed words and round each product to its bits
    /// 30–15. SSSE3.
    Pmulhrsw = 0x60b,
    /// PABSB (0F 38 1C): absolute value of signed bytes. SSSE3.
    Pabsb = 0x61c,
    /// PABSW (0F 38 1D): absolute value of signed words. SSSE3.
    Pabsw = 0x61d,
    /// PABSD (0F 38 1E): absolute value of signed dwords. SSSE3.
    Pabsd = 0x61e,
}

#[cfg(feature = "encode")]
impl MmxOp {
    /// Operands are in Intel order. MASKMOVQ accepts two MM operands, or
    /// the destination memory operand followed by those same registers.
    pub fn build(self, p: Profile, args: &[Operand<'_>]) -> Result<Instruction<'static>> {
        use MmxOp::*;
        check(p)?;
        let key = self as u16 & 0xfff;
        let mm = |arg| matches!(arg, Operand::Reg(id) if Register::from_id(id).is_ok_and(Register::is_mm));
        let gpr64 = |arg| matches!(arg, Operand::Reg(97..=128));
        let (op, g) = match (self, args) {
            (Movd, &[d, _]) => (if mm(d) { 0x26e } else { 0x27e }, 0),
            (Movq, &[d, s]) if gpr64(d) || gpr64(s) => (if mm(d) { 0x26e } else { 0x27e }, 4),
            (Movq, &[Operand::Mem(_), _]) => (0x27f, 0),
            (Pinsrw, &[_, s, _]) => (key, u8::from(gpr64(s)) << 2),
            (Pextrw | Pmovmskb, &[d, ..]) => (key, u8::from(gpr64(d)) << 2),
            (
                Psrlw | Psrld | Psrlq | Psraw | Psrad | Psllw | Pslld | Psllq,
                &[_, Operand::Imm(_)],
            ) => (
                0x270 + (key & 15),
                match key {
                    0x2d1..=0x2d3 => 2,
                    0x2e1 | 0x2e2 => 4,
                    _ => 6,
                },
            ),
            (Maskmovq, &[d, s]) => {
                return construct::make(
                    p,
                    key,
                    0,
                    8,
                    0,
                    &[strings::memory(7, p.mode as u8, 8), d, s],
                );
            }
            _ => (key, (self as u16 >> 12) as u8),
        };
        construct::make(p, op, g, 8, 0, args)
    }
}
