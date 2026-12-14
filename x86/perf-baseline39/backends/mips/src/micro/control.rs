//! Control transfers and PC-relative arithmetic. Release 6 compact branch
//! forms split according to equality and zero tests on the register fields.
use super::*;

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let code = w & 0xfc00_0000;
    let op = w >> 26;
    let r6 = i.profile.options & R6 != 0;
    let rs = w >> 16 & 31;
    let rt = w >> 21 & 31;
    match op {
        0 => {
            let name = match (w & 65535, r6) {
                (0x0f3c, false) => "jalr",
                (0x1f3c, false) => "jalr.hb",
                (0x4f3c, false) => "jalrs",
                (0x5f3c, false) => "jalrs.hb",
                (0x0f3c, true) => "jalrc",
                (0x1f3c, true) => "jalrc.hb",
                _ => return Err(Error::Unsupported),
            };
            if !r6 && rt == rs && rt != 0 {
                return Err(Error::Invalid);
            }
            let delay = if r6 {
                COMPACT
            } else if w & 0x4000 != 0 {
                DELAYED | SLOT16
            } else {
                DELAYED | SLOT32
            };
            set(i, w & 65535, name, &[g(rt), g(rs)], 2, 1);
            indirect(i, rs, rt != 0, delay);
            if w & 0x1000 != 0 {
                i.modifiers |= HAZARD_BARRIER;
            }
        }
        16 if !r6 => {
            let name = match rt {
                0 => "bltz",
                1 => "bltzal",
                2 => "bgez",
                3 => "bgezal",
                4 => "blez",
                5 => "bnezc",
                6 => "bgtz",
                7 => "beqzc",
                17 => "bltzals",
                19 => "bgezals",
                _ => return Err(Error::Unsupported),
            };
            set(
                i,
                code | rt << 21,
                name,
                &[g(rs), relative(i, w, 16, 1)],
                1,
                0,
            );
            i.flow = Flow::Conditional;
            match rt {
                1 | 3 | 17 | 19 => {
                    if rs == 31 {
                        return Err(Error::Invalid);
                    }
                    i.flow = Flow::Call;
                    i.modifiers |= DELAYED | LINK | if rt < 16 { SLOT32 } else { SLOT16 };
                }
                5 | 7 => i.modifiers |= COMPACT,
                _ => i.modifiers |= DELAYED,
            }
        }
        37 | 45 if !r6 => {
            set(
                i,
                code,
                if op == 37 { "beq" } else { "bne" },
                &[g(rs), g(rt), relative(i, w, 16, 1)],
                3,
                0,
            );
            i.flow = Flow::Conditional;
            i.modifiers |= DELAYED;
        }
        37 | 45 => {
            set(
                i,
                code,
                if op == 37 { "bc" } else { "balc" },
                &[relative(i, w, 26, 1)],
                0,
                0,
            );
            i.flow = if op == 37 {
                Flow::Branch
            } else {
                i.modifiers |= LINK;
                Flow::Call
            };
            i.modifiers |= COMPACT;
        }
        29 | 53 | 60 | 61 if !r6 => {
            let name = match op {
                29 => "jals",
                53 => "j",
                60 => "jalx",
                _ => "jal",
            };
            if op == 60 {
                i.modifiers |= EXCHANGE;
            }
            let shift = if op == 60 { 2 } else { 1 };
            let mask = (1u64 << (26 + shift)) - 1;
            let high = address(i.profile, i.ip.wrapping_add(4)) & !mask;
            set(
                i,
                code,
                name,
                &[To(high | u64::from(w & 0x3ff_ffff) << shift)],
                0,
                0,
            );
            i.modifiers |= DELAYED;
            i.flow = if op == 53 {
                Flow::Branch
            } else {
                i.modifiers |= LINK | if op == 29 { SLOT16 } else { SLOT32 };
                Flow::Call
            };
        }
        30 if !r6 => {
            let target = address(i.profile, (i.ip & !3).wrapping_add_signed(sign(w, 23) << 2));
            set(i, code, "addiupc", &[compact_g(w >> 23), To(target)], 0, 1);
        }
        30 => return standard::memory::pc(i, w),
        // The major assignments follow MD00594 sections 11.1 and 11.2,
        // including the R6.01 corrections. LLVM 23 swaps these two opcodes.
        32 | 40 if r6 && rt == 0 => {
            let link = op == 40;
            set(
                i,
                code | 1,
                if link { "jialc" } else { "jic" },
                &[g(rs), Signed(sign(w, 16))],
                1,
                0,
            );
            indirect(i, if w & 65535 == 0 { rs } else { 0 }, link, COMPACT);
        }
        32 | 40 if r6 && rt != 0 => {
            set(
                i,
                code,
                if op == 32 { "beqzc" } else { "bnezc" },
                &[g(rt), relative(i, w, 21, 2)],
                1,
                0,
            );
            i.modifiers |= COMPACT;
            i.flow = Flow::Conditional;
        }
        29 | 31 if r6 && rs >= rt => {
            i.modifiers |= COMPACT;
            i.flow = Flow::Conditional;
            set(
                i,
                code | 3,
                if op == 29 { "bovc" } else { "bnvc" },
                &[g(rs), g(rt), relative(i, w, 16, 1)],
                3,
                0,
            );
        }
        29 | 31 | 48 | 53 | 56 | 61 if r6 && rt != 0 => {
            i.modifiers |= COMPACT;
            i.flow = Flow::Conditional;
            if rs == 0 || rs == rt {
                let link = !matches!(op, 53 | 61);
                if link {
                    i.modifiers |= LINK;
                    i.flow = Flow::Call
                }
                let name = match (op, rs == 0) {
                    (29, _) => "beqzalc",
                    (31, _) => "bnezalc",
                    (48, true) => "blezalc",
                    (48, false) => "bgezalc",
                    (56, true) => "bgtzalc",
                    (56, false) => "bltzalc",
                    (53, true) => "bgtzc",
                    (53, false) => "bltzc",
                    (_, true) => "blezc",
                    (_, false) => "bgezc",
                };
                // Bits 1:0 in the form ID identify zero and equal register constraints.
                let form = code | if rs == 0 { 1 } else { 2 };
                set(
                    i,
                    form,
                    name,
                    &[g(rt), relative(i, w, 16, if link { 1 } else { 2 })],
                    1,
                    0,
                );
            } else {
                let name = match op {
                    29 => "beqc",
                    31 => "bnec",
                    48 => "bgeuc",
                    56 => "bltuc",
                    53 => "bltc",
                    _ => "bgec",
                };
                set(i, code, name, &[g(rs), g(rt), relative(i, w, 16, 2)], 3, 0);
            }
        }
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}

#[cfg(feature = "encode")]
pub(super) fn encode(i: &Instruction<'_>, ip: u64) -> Result<u32> {
    let [a, b, c, ..] = i.operands;
    let op = i.code >> 26;
    let r6 = i.profile.options & R6 != 0;
    let rel = |o, bits, shift| displacement(i, o, ip.wrapping_add(4), shift, bits);
    let bits = match op {
        0 => r(a)? << 21 | r(b)? << 16,
        16 => r(a)? << 16 | rel(b, 16, 1)?,
        37 | 45 if !r6 => r(a)? << 16 | r(b)? << 21 | rel(c, 16, 1)?,
        37 | 45 => rel(a, 26, 1)?,
        29 | 53 | 60 | 61 if !r6 => {
            let t = target(i.profile, a)?;
            let shift = if op == 60 { 2 } else { 1 };
            if t & ((1 << shift) - 1) != 0 {
                return Err(Error::Alignment);
            }
            if (t ^ address(i.profile, ip.wrapping_add(4))) >> (26 + shift) != 0 {
                return Err(Error::Range);
            }
            (t >> shift) as u32 & 0x3ff_ffff
        }
        30 if !r6 => compact_reg(a)? << 23 | displacement(i, b, ip & !3, 2, 23)?,
        30 => return standard::memory::encode(i, ip),
        32 | 40 if r6 && i.code & 1 != 0 => return Ok((op << 26) | r(a)? << 16 | s(b, 16)?),
        32 | 40 if r6 => r(a)? << 21 | rel(b, 21, 2)?,
        29 | 31 | 48 | 53 | 56 | 61 if r6 => {
            let regs = match i.code & 3 {
                0 => r(a)? << 16 | r(b)? << 21 | rel(c, 16, 2)?,
                3 if matches!(op, 29 | 31) => r(a)? << 16 | r(b)? << 21 | rel(c, 16, 1)?,
                tag @ (1 | 2) => {
                    let rs = if tag == 2 { r(a)? } else { 0 };
                    r(a)? << 21 | rs << 16 | rel(b, 16, if matches!(op, 53 | 61) { 2 } else { 1 })?
                }
                _ => return Err(Error::Unsupported),
            };
            return Ok(op << 26 | regs);
        }
        _ => return Err(Error::Unsupported),
    };
    Ok(i.code | bits)
}
