use super::*;
pub(super) mod float;
mod lane;
mod simd;
mod transfer;
pub(super) fn gp(n: u32, x: bool, sp: bool) -> u16 {
    if sp && n == 31 {
        if x { SP } else { WSP }
    } else {
        n as u16 + if x { 32 } else { 0 }
    }
}
// Logical immediates repeat a rotated, nonempty run of ones. The highest
// set bit of N:NOT(imms) gives log2 of the repetition period.
pub(super) fn expand_mask(w: u32, x: bool) -> Result<u64> {
    let s = w >> 10 & 63;
    let size_tag = (w >> 22 & 1) << 6 | (!s & 63);
    if size_tag < 2 || !x && size_tag >= 64 {
        return Err(Error::Invalid);
    }
    let log_size = size_tag.ilog2();
    let ones = (s & ((1 << log_size) - 1)) + 1;
    if ones == 1 << log_size {
        return Err(Error::Invalid);
    }
    const REPEAT: [u64; 7] = [
        0,
        0x5555_5555_5555_5555,
        0x1111_1111_1111_1111,
        0x0101_0101_0101_0101,
        0x0001_0001_0001_0001,
        0x0000_0001_0000_0001,
        1,
    ];
    let mask = ((1u64 << ones) - 1) * REPEAT[log_size as usize];
    let mask = mask.rotate_right(w >> 16 & 63);
    Ok(if x { mask } else { mask & 0xffff_ffff })
}

#[cfg(feature = "encode")]
pub(super) fn mask_fields(op: Operand<'_>, x: bool, bytes: &[u8]) -> Result<u32> {
    let Imm(value) = op else {
        return Err(Error::Operand);
    };
    // Preserve ignored upper rotation bits when an existing mask is retained.
    if let Ok(raw) = <[u8; 4]>::try_from(bytes) {
        let word = u32::from_le_bytes(raw);
        if word & 0x1f800000 == 0x12000000 && expand_mask(word, x) == Ok(value) {
            return Ok(word & 0x007ffc00);
        }
    }
    let full = if x {
        value
    } else if value <= u32::MAX as u64 {
        value | value << 32
    } else {
        return Err(Error::Range);
    };
    // A valid 64-bit pattern has one rising edge per repeated element.
    let starts = full & !full.rotate_left(1);
    let groups = starts.count_ones();
    if !groups.is_power_of_two() {
        return Err(Error::Range);
    }
    let width = 64 >> groups.trailing_zeros();
    let run = full.count_ones() >> groups.trailing_zeros();
    let r = starts.trailing_zeros().wrapping_neg() & (width - 1);
    let s = (width * 2u32).wrapping_neg() & 63 | (run - 1);
    let fields = u32::from(width == 64) << 22 | r << 16 | s << 10;
    if expand_mask(fields, x) != Ok(value) {
        return Err(Error::Range);
    }
    Ok(fields)
}

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    if sme::matches(w) {
        return sme::decode(i, w);
    }
    if sve::matches(w) {
        return sve::decode(i, w);
    }
    if let Some(result) = lsui::decode(i, w) {
        return result;
    }
    if let Some(form) = ordered::parse(w) {
        form.decode(i, w);
        return Ok(());
    }
    if let Some(form) = rcw::parse(w) {
        return form.decode(i, w);
    }
    if load::special(w) {
        return load::decode(i, w);
    }
    if atomic::matches(w) {
        return atomic::decode(i, w);
    }
    if fpatomic::matches(w) {
        return fpatomic::decode(i, w);
    }
    if let Some(result) = mte::decode(i, w) {
        return result;
    }
    if let Some(result) = mops::decode(i, w) {
        return result;
    }
    if apple::matches(w) {
        return apple::decode(i, w);
    }
    if let Some(result) = crypto::decode(i, w) {
        return result;
    }
    if let Some(result) = integer::decode(i, w) {
        return result;
    }
    if matches!(w >> 24, 0xd4..=0xd6)
        && let Some(result) = system::decode_extra(i, w)
    {
        return result;
    }
    if let Some(result) = pauth::decode(i, w) {
        return result;
    }
    if matches!(w >> 24, 0xd4..=0xd6) && system::decode64(i, w) {
        return Ok(());
    }
    match w & 0x1e00_0000 {
        _ if lane::matches(w) => return lane::decode(i, w),
        0x1e00_0000 if w & 0x6000_0000 == 0 => return float::decode(i, w),
        0x1e00_0000 if matches!(w >> 24, 0x5e | 0x7e | 0x5f | 0x7f) => return simd::decode(i, w),
        0x0e00_0000 if w >> 31 == 0 => return simd::decode(i, w),
        _ if transfer::matches(w) => return transfer::decode(i, w),
        _ => (),
    }
    let ip = i.ip;
    let x = w >> 31 != 0;
    let d = w & 31;
    let n = w >> 5 & 31;
    let m = w >> 16 & 31;
    let rd = Reg(gp(d, x, false));
    let rn = Reg(gp(n, x, false));
    let rm = Reg(gp(m, x, false));
    let rel = |v, b| To(ip.wrapping_add_signed(sign(v, b) * 4));
    let op = (w >> 29 & 3) as usize;
    let alu = ["add", "adds", "sub", "subs"][op];
    if matches!(
        w,
        0xd503201f | 0xd503203f | 0xd503205f | 0xd503207f | 0xd503209f | 0xd50320bf
    ) {
        set(
            i,
            w,
            ["nop", "yield", "wfe", "wfi", "sev", "sevl"][(w >> 5 & 7) as usize],
            &[],
            0,
            0,
        );
    } else if matches!(
        w & 0xffe0001f,
        0xd4000001 | 0xd4000002 | 0xd4000003 | 0xd4200000 | 0xd4400000
    ) {
        let code = w & 0xffe0001f;
        let name = match code {
            0xd4000001 => "svc",
            0xd4000002 => "hvc",
            0xd4000003 => "smc",
            0xd4200000 => "brk",
            _ => "hlt",
        };
        set(i, code, name, &[Imm((w >> 5 & 65535) as u64)], 0, 0);
        i.flow = Flow::Trap;
    } else if w & 0x7c000000 == 0x14000000 {
        set(
            i,
            w & 0xfc000000,
            if x { "bl" } else { "b" },
            &[rel(w, 26)],
            0,
            0,
        );
        i.flow = if x {
            i.modifiers |= LINK;
            Flow::Call
        } else {
            Flow::Branch
        };
    } else if w & 0x7e00_0000 == 0x7400_0000 {
        return branch64::decode(i, w);
    } else if w >> 24 == 0x54 {
        let cond = w & 15;
        let consistent = w & 16 != 0;
        i.available = !consistent || i.profile.options & HBC != 0;
        set(
            i,
            w & 0xff00_0010,
            if consistent { "bc" } else { "b" },
            &[rel(w >> 5, 19)],
            0,
            0,
        );
        pred(i, cond);
        i.flow = if cond < 14 {
            Flow::Conditional
        } else {
            Flow::Branch
        };
    } else if (w & 0x7e000000) == 0x34000000 {
        set(
            i,
            w & 0xff000000,
            if w >> 24 & 1 != 0 { "cbnz" } else { "cbz" },
            &[rd, rel(w >> 5, 19)],
            1,
            0,
        );
        i.flow = Flow::Conditional;
    } else if w & 0x7e000000 == 0x36000000 {
        let bit = (w >> 19 & 31) | ((w >> 31) << 5);
        set(
            i,
            w & 0xff000000,
            if w >> 24 & 1 != 0 { "tbnz" } else { "tbz" },
            &[rd, Imm(bit as u64), rel(w >> 5, 14)],
            1,
            0,
        );
        i.flow = Flow::Conditional;
    } else if matches!(w & 0xfffffc1f, 0xd61f0000 | 0xd63f0000 | 0xd65f0000) {
        let c = w & 0xfffffc1f;
        let (name, flow) = match c {
            0xd61f0000 => ("br", Flow::Indirect),
            0xd63f0000 => {
                i.modifiers |= LINK;
                ("blr", Flow::Call)
            }
            _ => ("ret", Flow::Return),
        };
        set(i, c, name, &[rn], 1, 0);
        i.flow = flow;
    } else if w & 0x1f000000 == 0x10000000 {
        let off = sign((w >> 5 & 0x7ffff) << 2 | (w >> 29 & 3), 21);
        let target = if x {
            i.modifiers |= PAGE;
            (ip & !4095).wrapping_add_signed(off * 4096)
        } else {
            ip.wrapping_add_signed(off)
        };
        set(
            i,
            w & 0x9f000000,
            if x { "adrp" } else { "adr" },
            &[Reg(gp(d, true, false)), To(target)],
            0,
            1,
        );
    } else if w & 0x1f800000 == 0x11000000 {
        let s = op & 1 != 0;
        set(
            i,
            w & 0xff800000,
            alu,
            &[
                Reg(gp(d, x, !s)),
                Reg(gp(n, x, true)),
                Imm((w >> 10 & 4095) as u64),
                Imm(if w >> 22 & 1 == 1 { 12 } else { 0 }),
            ],
            2,
            1,
        );
        if s {
            i.effects.written = NZCV
        }
    } else if w & 0x1f200000 == 0x0b000000 || w & 0x1f000000 == 0x0a000000 {
        let logical = w >> 24 & 1 == 0;
        let kind = w >> 22 & 3;
        let shift = w >> 10 & 63;
        if !x && shift >= 32 || !logical && kind == 3 {
            return Err(Error::Invalid);
        }
        let name = if logical {
            ["and", "bic", "orr", "orn", "eor", "eon", "ands", "bics"]
                [op * 2 + (w >> 21 & 1) as usize]
        } else {
            alu
        };
        set(
            i,
            w & 0xff200000,
            name,
            &[rd, rn, rm, Imm(kind as u64), Imm(shift as u64)],
            6,
            1,
        );
        if logical && op == 3 {
            i.effects.written = N | Z;
            i.effects.cleared = C | V
        } else if !logical && op & 1 != 0 {
            i.effects.written = NZCV
        }
    } else if w & 0x1f800000 == 0x12000000 {
        let mask = expand_mask(w, x)?;
        set(
            i,
            w & 0xff800000,
            ["and", "orr", "eor", "ands"][op],
            &[Reg(gp(d, x, op != 3)), rn, Imm(mask)],
            2,
            1,
        );
        if op == 3 {
            i.effects.written = N | Z;
            i.effects.cleared = C | V;
        }
    } else if w & 0x1f800000 == 0x13000000 {
        let r = w >> 16 & 63;
        let s = w >> 10 & 63;
        if op == 3 || w >> 22 & 1 != w >> 31 || !x && (r | s) >= 32 {
            return Err(Error::Invalid);
        }
        set(
            i,
            w & 0xffc00000,
            ["sbfm", "bfm", "ubfm"][op],
            &[rd, rn, Imm(r as u64), Imm(s as u64)],
            if op == 1 { 3 } else { 2 },
            1,
        );
    } else if w & 0x7fa00000 == 0x13800000 {
        let lsb = w >> 10 & 63;
        if w >> 22 & 1 != w >> 31 || !x && lsb >= 32 {
            return Err(Error::Invalid);
        }
        set(
            i,
            w & 0xffe00000,
            "extr",
            &[rd, rn, rm, Imm(lsb as u64)],
            6,
            1,
        );
    } else if w & 0x1f800000 == 0x12800000 {
        let shift = (w >> 21 & 3) * 16;
        if !x && shift >= 32 || op == 1 {
            return Err(Error::Invalid);
        }
        set(
            i,
            w & 0xff800000,
            ["movn", "", "movz", "movk"][op],
            &[rd, Imm((w >> 5 & 65535) as u64), Imm(shift as u64)],
            (op == 3) as u8,
            1,
        );
    } else if matches!(
        w & 0x7fe0fc00,
        0x1ac00800
            | 0x1ac00c00
            | 0x1ac02000
            | 0x1ac02400
            | 0x1ac02800
            | 0x1ac02c00
            | 0x1a000000
            | 0x3a000000
            | 0x5a000000
            | 0x7a000000
    ) {
        let name = if w >> 21 & 7 == 0 {
            i.effects.read = C;
            if op & 1 != 0 {
                i.effects.written = NZCV
            }
            ["adc", "adcs", "sbc", "sbcs"][op]
        } else {
            match w >> 10 & 63 {
                2 => "udiv",
                3 => "sdiv",
                8 => "lslv",
                9 => "lsrv",
                10 => "asrv",
                _ => "rorv",
            }
        };
        set(i, w & 0xffe0fc00, name, &[rd, rn, rm], 6, 1);
    } else if w & 0x7fe00000 == 0x1b000000 {
        set(
            i,
            w & 0xffe08000,
            if w >> 15 & 1 == 0 { "madd" } else { "msub" },
            &[rd, rn, rm, Reg(gp(w >> 10 & 31, x, false))],
            14,
            1,
        );
    } else if load::matches(w) {
        return load::decode(i, w);
    } else {
        return Err(Error::Unsupported);
    }
    Ok(())
}
#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    if i.modifiers & MATRIX != 0 {
        return sme::encode(i);
    }
    if sve::matches(i.code) {
        return sve::encode(i);
    }
    if let Some(form) = lsui::Form::of(i) {
        return form.encode(i);
    }
    if let Some(form) = ordered::Form::of(i) {
        return form.encode(i);
    }
    if let Some(form) = rcw::Form::of(i) {
        return form.encode(i);
    }
    if load::special(i.code) {
        return load::encode(i, ip);
    }
    if atomic::matches(i.code) {
        return atomic::encode(i);
    }
    if fpatomic::matches(i.code) {
        return fpatomic::encode(i);
    }
    if let Some(op) = mte::Op::of(i) {
        return op.encode(i);
    }
    if let Some(form) = mops::Form::of(i) {
        return form.encode(i);
    }
    if apple::matches(i.code) {
        return apple::encode(i);
    }
    if let Some(result) = crypto::encode(i) {
        return result;
    }
    if let Some(form) = integer::Form::of(i) {
        return form.word(i);
    }
    if let Some(form) = pauth::Form::of(i) {
        return form.word(i, ip);
    }
    let [a, b, c, d, e] = i.operands;
    let op = i.code;
    match op & 0x1e00_0000 {
        _ if lane::matches(op) => return lane::encode(i),
        0x1e00_0000 if op & 0x6000_0000 == 0 => return float::encode(i),
        0x1e00_0000 if matches!(op >> 24, 0x5e | 0x7e | 0x5f | 0x7f) => return simd::encode(i),
        0x0e00_0000 if op >> 31 == 0 => return simd::encode(i),
        _ if transfer::matches(op) => return transfer::encode(i, ip),
        _ => (),
    }
    let rel = |o, bits| offset(to(o)?.wrapping_sub(ip) as i64, 2, bits);
    let x = op >> 31 != 0;
    let w = match op {
        0xd503201f | 0xd503203f | 0xd503205f | 0xd503207f | 0xd503209f | 0xd50320bf => 0,
        _ if op >> 24 == 0xd5
            || matches!(
                op,
                0xd69f03e0 | 0xd6bf03e0 | 0xd4a0_0001..=0xd4a0_0003 | 0xd4e0_0000 | 0xd6ff_03e0
            ) =>
        {
            return system::encode64(i);
        }
        0xd4000001 | 0xd4000002 | 0xd4000003 | 0xd4200000 | 0xd4400000 => imm(a)? << 5,
        0x14000000 | 0x94000000 => rel(a, 26)?,
        0x54000000 | 0x54000010 => {
            if op & 16 != 0 && (i.profile.options & HBC == 0 || !i.available) {
                return Err(Error::Profile);
            }
            rel(a, 19)? << 5 | u32::from(condition(i).ok_or(Error::Operand)?)
        }
        _ if op & 0x7e00_0000 == 0x7400_0000 => return branch64::encode(i, ip),
        0x34000000 | 0xb4000000 | 0x35000000 | 0xb5000000 => r(a)? | rel(b, 19)? << 5,
        0x36000000 | 0xb6000000 | 0x37000000 | 0xb7000000 => {
            r(a)? | (imm(b)? & 31) << 19 | rel(c, 14)? << 5
        }
        0xd61f0000 | 0xd63f0000 | 0xd65f0000 => r(a)? << 5,
        0x10000000 | 0x90000000 => {
            let imm = offset(
                to(b)?.wrapping_sub(if x { ip & !4095 } else { ip }) as i64,
                if x { 12 } else { 0 },
                21,
            )?;
            r(a)? | (imm & 3) << 29 | (imm >> 2) << 5
        }
        _ if op & 0x1f800000 == 0x11000000 => {
            r(a)? | r(b)? << 5 | imm(c)? << 10 | ((imm(d)? == 12) as u32) << 22
        }
        _ if op & 0x1f800000 == 0x12800000 => r(a)? | imm(b)? << 5 | (imm(c)? / 16) << 21,
        _ if op & 0x1f800000 == 0x12000000 => r(a)? | r(b)? << 5 | mask_fields(c, x, i.bytes)?,
        _ if op & 0x1f800000 == 0x13000000 => {
            let (rot, end) = (imm(c)?, imm(d)?);
            if rot | end >= if x { 64 } else { 32 } {
                return Err(Error::Range);
            }
            r(a)? | r(b)? << 5 | rot << 16 | end << 10
        }
        0x13800000 | 0x93c00000 => {
            let lsb = imm(d)?;
            if lsb >= if x { 64 } else { 32 } {
                return Err(Error::Range);
            }
            r(a)? | r(b)? << 5 | r(c)? << 16 | lsb << 10
        }
        _ if op & 0x1e000000 == 0x0a000000 => {
            r(a)? | r(b)? << 5 | r(c)? << 16 | imm(d)? << 22 | imm(e)? << 10
        }
        _ if op & 0x1f000000 == 0x1a000000 => r(a)? | r(b)? << 5 | r(c)? << 16,
        _ if op & 0x1f000000 == 0x1b000000 => r(a)? | r(b)? << 5 | r(c)? << 16 | r(d)? << 10,
        _ if load::matches(op) => return load::encode(i, ip),
        _ => return Err(Error::Unsupported),
    };
    Ok(op | w)
}
