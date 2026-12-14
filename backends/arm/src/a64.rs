use super::*;
pub(crate) mod base;
pub(super) mod float;
mod lane;
pub(crate) mod simd;
mod transfer;

/// Standard FP/SIMD transfers use form codes with bits 20:16 cleared.
/// This excludes the LRCPC3 lane encodings in the structure region.
/// Pair size 3 belongs to LSUI instead.
pub(super) fn fp_transfer(i: &Instruction<'_>) -> bool {
    i.profile.target == Target::Arm
        && i.profile.mode == 64
        && i.code & 0x001f_0000 == 0
        && transfer::matches(i.code)
        && !(fp_pair(i.code) && i.code >> 30 == 3)
}

/// Single-register FP transfer size as log2(bytes). Bit 23 selects Q.
pub(super) fn fp_size(w: u32) -> Result<u32> {
    let size = w >> 30 | (w >> 21 & 4);
    if size > 4 {
        return Err(Error::Invalid);
    }
    Ok(size)
}

pub(super) fn fp_structure(w: u32) -> bool {
    w & 0xbe00_0000 == 0x0c00_0000
}

pub(super) fn fp_pair(w: u32) -> bool {
    w & 0x3e00_0000 == 0x2c00_0000
}

pub(super) fn gp(n: u32, x: bool, sp: bool) -> u16 {
    if sp && n == 31 {
        if x { SP } else { WSP }
    } else {
        n as u16 + if x { 32 } else { 0 }
    }
}
// Logical immediates repeat a rotated, nonempty run of ones. The highest
// set bit of N:NOT(imms) gives log2 of the repetition period.
fn mask_shape(w: u32, x: bool) -> Result<(u32, u32)> {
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
    Ok((ones, log_size))
}
pub(super) fn expand_mask(w: u32, x: bool) -> Result<u64> {
    let (ones, log_size) = mask_shape(w, x)?;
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
    if let Some(head) = base::select(&i.profile, w)? {
        return head.fill(i, w);
    }
    extended(i, w)
}
/// Compact selection of the extension families that follow Advanced SIMD,
/// SME and SVE in [extended]: the general decoder's form ID, modifiers,
/// flow and availability, or its error, without the editable record. Each
/// encoding group tries only the families that can claim its words, in
/// the order of [extended]. `None` leaves the word to the general reader.
#[inline(always)]
pub(super) fn brief(p: &Profile, w: u32) -> Result<Option<base::Head>> {
    match w >> 25 & 15 {
        4 | 6 | 12 | 14 => transfer_brief(p, w),
        // ADDG, SUBG and AUTIASPPC among the immediate operations.
        8 | 9 => mte::brief(p, w).or_else(|| pauth::brief(p, w)),
        10 | 11 => control_brief(p, w),
        // Tag arithmetic, CRC32 and pointer authentication.
        5 | 13 => mte::brief(p, w)
            .or_else(|| crypto::brief(p, w).map(Ok))
            .or_else(|| pauth::brief(p, w)),
        7 | 15 => crypto::brief(p, w).map(Ok),
        _ => None,
    }
    .transpose()
}

// Loads and stores.
fn transfer_brief(p: &Profile, w: u32) -> Option<Result<base::Head>> {
    if let Some(head) = lsui::brief(p, w) {
        return Some(head);
    }
    if let Some(form) = ordered::parse(w) {
        return Some(Ok(form.head(p, w)));
    }
    if let Some(form) = rcw::parse(w) {
        return Some(form.head(p, w));
    }
    if let Some(head) = load::brief_special(p, w) {
        return Some(head);
    }
    if atomic::matches(w) {
        return Some(atomic::brief(p, w));
    }
    if fpatomic::matches(w) {
        return Some(fpatomic::brief(p, w));
    }
    if let Some(head) = mte::brief(p, w).or_else(|| mops::brief(p, w)) {
        return Some(head);
    }
    if let Some(head) = pauth::brief(p, w) {
        return Some(head);
    }
    load::matches(w).then(|| load::brief_remaining(p, w))
}

// Branches, exception generation and system instructions.
fn control_brief(p: &Profile, w: u32) -> Option<Result<base::Head>> {
    let system = matches!(w >> 24, 0xd4..=0xd6);
    if system && let Some(head) = system::brief_extra(p, w) {
        return Some(head);
    }
    if let Some(head) = pauth::brief(p, w) {
        return Some(head);
    }
    if system && let Some(head) = system::brief64(w) {
        return Some(Ok(head));
    }
    if matches!(
        w,
        0xd503201f | 0xd503203f | 0xd503205f | 0xd503207f | 0xd503209f | 0xd50320bf
    ) {
        return Some(Ok(base::Head::extended(w, 0, true)));
    }
    (w & 0x7e00_0000 == 0x7400_0000).then(|| branch64::brief(p, w))
}

#[inline(never)]
pub(super) fn extended(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    if let Some(result) = simd::decode(i, w) {
        return result;
    }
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
    } else if w & 0x7e00_0000 == 0x7400_0000 {
        return branch64::decode(i, w);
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
        return form.word(i, ip);
    }
    if let Some(form) = pauth::Form::of(i) {
        return form.word(i, ip);
    }
    let [a, b, c, ..] = i.operands;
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
        _ if load::matches(op) => return load::encode(i, ip),
        _ => return Err(Error::Unsupported),
    };
    Ok(op | w)
}

/// Shared packing for the base integer reader and byte-free assembly.
/// The caller checks register classes and operand count by decoding the word.
#[cfg(feature = "encode")]
pub(super) fn encode_integer(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    let [a, b, c, d, e] = i.operands;
    let op = i.code;
    let x = op >> 31 != 0;
    let width = if x { 64 } else { 32 };
    let w = match op {
        0x10000000 | 0x90000000 => {
            let imm = offset(
                to(b)?.wrapping_sub(if x { ip & !4095 } else { ip }) as i64,
                if x { 12 } else { 0 },
                21,
            )?;
            r(a)? | (imm & 3) << 29 | (imm >> 2) << 5
        }
        _ if op & 0x1f800000 == 0x11000000 => {
            let (value, shift) = (imm(c)?, imm(d)?);
            if value > 4095 || !matches!(shift, 0 | 12) {
                return Err(Error::Range);
            }
            r(a)? | r(b)? << 5 | value << 10 | u32::from(shift == 12) << 22
        }
        _ if op & 0x1f800000 == 0x12800000 => {
            let (value, shift) = (imm(b)?, imm(c)?);
            if value > 65535 || shift >= width || shift & 15 != 0 {
                return Err(Error::Range);
            }
            r(a)? | value << 5 | (shift / 16) << 21
        }
        _ if op & 0x1f800000 == 0x12000000 => r(a)? | r(b)? << 5 | mask_fields(c, x, i.bytes)?,
        _ if op & 0x1f800000 == 0x13000000 => {
            let (rot, end) = (imm(c)?, imm(d)?);
            if rot | end >= width {
                return Err(Error::Range);
            }
            r(a)? | r(b)? << 5 | rot << 16 | end << 10
        }
        0x13800000 | 0x93c00000 => {
            let lsb = imm(d)?;
            if lsb >= width {
                return Err(Error::Range);
            }
            r(a)? | r(b)? << 5 | r(c)? << 16 | lsb << 10
        }
        _ if op & 0x1e000000 == 0x0a000000 => {
            let (kind, shift) = (imm(d)?, imm(e)?);
            // ROR (#3) exists only for logical instructions.
            if kind > 3 || kind == 3 && op & 0x0100_0000 != 0 || shift >= width {
                return Err(Error::Range);
            }
            r(a)? | r(b)? << 5 | r(c)? << 16 | kind << 22 | shift << 10
        }
        _ if op & 0x1f000000 == 0x1a000000 => r(a)? | r(b)? << 5 | r(c)? << 16,
        _ if op & 0x1f000000 == 0x1b000000 => r(a)? | r(b)? << 5 | r(c)? << 16 | r(d)? << 10,
        _ => return Err(Error::Unsupported),
    };
    Ok(op | w)
}
