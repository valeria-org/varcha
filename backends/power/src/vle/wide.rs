//! Dedicated 32-bit VLE forms from VLEPEM, chapter 3.
use super::*;

pub(super) fn decode(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let primary = w >> 26;
    let t = w >> 21 & 31;
    let a = w >> 16 & 31;
    match primary {
        6 if w & 0x8000 != 0 => scaled(i, w, t, a)?,
        6 if w >> 8 & 0xfe == 0x10 => context(i, w, a)?,
        6 => {
            let code = w & 0xfc00_ff00;
            let (name, width, load) = match code {
                0x1800_0000 => ("e_lbzu", 8, true),
                0x1800_0100 => ("e_lhzu", 16, true),
                0x1800_0200 => ("e_lwzu", 32, true),
                0x1800_0300 => ("e_lhau", 16, true),
                0x1800_0400 => ("e_stbu", 8, false),
                0x1800_0500 => ("e_sthu", 16, false),
                0x1800_0600 => ("e_stwu", 32, false),
                0x1800_0800 => ("e_lmw", 32 * (32 - t as u16), true),
                0x1800_0900 => ("e_stmw", 32 * (32 - t as u16), false),
                _ => return Err(Error::Unsupported),
            };
            if code < 0x1800_0800 {
                if a == 0 || (load && a == t) {
                    return Err(Error::Invalid);
                }
                i.modifiers |= WRITEBACK;
            } else {
                // E_LMW forbids loading the base register even if RA=0.
                if load && a >= t {
                    return Err(Error::Invalid);
                }
                if a == 0 {
                    i.modifiers |= ZERO_BASE;
                }
            }
            let mem = Memory {
                base: a as u16,
                width,
                displacement: sign(w.into(), 8),
                ..Memory::default()
            };
            transfer(i, name, code, g(t), mem, load);
        }
        7 => set(
            i,
            7 << 26,
            "e_add16i",
            &[g(t), g(a), Signed(sign(w.into(), 16))],
            2,
            1,
        ),
        12..=14 | 20..=23 => {
            let (name, width) = match primary {
                12 => ("e_lbz", 8),
                13 => ("e_stb", 8),
                14 => ("e_lha", 16),
                20 => ("e_lwz", 32),
                21 => ("e_stw", 32),
                22 => ("e_lhz", 16),
                _ => ("e_sth", 16),
            };
            if a == 0 {
                i.modifiers |= ZERO_BASE;
            }
            transfer(
                i,
                name,
                primary << 26,
                g(t),
                displacement(w, width, false),
                primary & 1 == 0,
            )
        }
        28 => split(i, w, t, a)?,
        29 => {
            let insert = w & 1 == 0;
            let ops = [
                g(a),
                g(t),
                Imm((w >> 11 & 31).into()),
                Imm((w >> 6 & 31).into()),
                Imm((w >> 1 & 31).into()),
            ];
            set(
                i,
                w & 0xfc00_0001,
                if insert { "e_rlwimi" } else { "e_rlwinm" },
                &ops,
                if insert { 3 } else { 2 },
                1,
            );
        }
        31 => extended(i, w, t, a, w >> 11 & 31)?,
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}

fn context(i: &mut Instruction<'_>, w: u32, base: u32) -> Result<()> {
    use ContextGroup::*;
    let code = w & 0xffe0_ff00;
    let transfer = ContextTransfer::select(code).ok_or(Error::Unsupported)?;
    let (width, names) = match transfer.group {
        Gpr => (352, ["e_lmvgprw", "e_stmvgprw"]),
        Spr => (128, ["e_lmvsprw", "e_stmvsprw"]),
        Srr => (64, ["e_lmvsrrw", "e_stmvsrrw"]),
        Csrr => (64, ["e_lmvcsrrw", "e_stmvcsrrw"]),
        Dsrr => (64, ["e_lmvdsrrw", "e_stmvdsrrw"]),
        Mcsrr => (64, ["e_lmvmcsrrw", "e_stmvmcsrrw"]),
    };
    if transfer.group == Spr {
        if transfer.load {
            i.modifiers |= WRITE_LR | WRITE_CTR | WRITE_XER;
            i.effects.written = u32::MAX;
        } else {
            i.modifiers |= READ_LR | READ_CTR | READ_XER;
            i.effects.read = u32::MAX;
        }
    }
    if base == 0 {
        i.modifiers |= ZERO_BASE;
    }
    let m = Memory {
        base: base as u16,
        width,
        displacement: sign(w.into(), 8),
        ..Memory::default()
    };
    set(
        i,
        code,
        names[usize::from(!transfer.load)],
        &[Mem(m)],
        u8::from(transfer.load),
        u8::from(!transfer.load),
    );
    Ok(())
}

pub(super) fn expand(w: u32) -> u32 {
    let shift = (w >> 8 & 3) * 8;
    let fill = if w & 0x400 == 0 { 0 } else { !(0xff << shift) };
    fill | (w & 0xff) << shift
}

fn scaled(i: &mut Instruction<'_>, w: u32, t: u32, a: u32) -> Result<()> {
    let value = expand(w);
    let code = w & 0xfc00_f800;
    if code == 0x1800_a800 {
        let field = t & 3;
        let (name, arg) = match t >> 2 {
            0 => ("e_cmpi", Signed(i64::from(value as i32))),
            1 => ("e_cmpli", Imm(value.into())),
            _ => return Err(Error::Unsupported),
        };
        compare(i, field);
        set(
            i,
            w & 0xff80_f800,
            name,
            &[Imm(field.into()), g(a), arg],
            2,
            0,
        );
        return Ok(());
    }
    let name = match code {
        0x1800_8000 => "e_addi",
        0x1800_8800 => "e_addi.",
        0x1800_9000 => "e_addic",
        0x1800_9800 => "e_addic.",
        0x1800_a000 => "e_mulli",
        0x1800_b000 => "e_subfic",
        0x1800_b800 => "e_subfic.",
        0x1800_c000 => "e_andi",
        0x1800_c800 => "e_andi.",
        0x1800_d000 => "e_ori",
        0x1800_d800 => "e_ori.",
        0x1800_e000 => "e_xori",
        0x1800_e800 => "e_xori.",
        _ => return Err(Error::Unsupported),
    };
    if matches!(w >> 12 & 15, 9 | 11) {
        i.modifiers |= WRITE_XER;
    }
    if code & 0x800 != 0 {
        record(i);
    }
    let ops = if code >= 0x1800_c000 {
        [g(a), g(t), Imm(value.into())]
    } else {
        [g(t), g(a), Signed(i64::from(value as i32))]
    };
    set(i, code, name, &ops, 2, 1);
    Ok(())
}

// The LI20, I16A and I16L formats split one immediate around the XO field.
fn split(i: &mut Instruction<'_>, w: u32, t: u32, a: u32) -> Result<()> {
    let low = w & 0x7ff;
    if w & 0x8000 == 0 {
        let imm = (w & 0x7800) << 5 | a << 11 | low;
        set(
            i,
            0x7000_0000,
            "e_li",
            &[g(t), Signed(sign(imm.into(), 20))],
            0,
            1,
        );
        return Ok(());
    }
    let code = w & 0xfc00_f800;
    let name = match code {
        0x7000_8800 => "e_add2i.",
        0x7000_9000 => "e_add2is",
        0x7000_9800 => "e_cmp16i",
        0x7000_a000 => "e_mull2i",
        0x7000_a800 => "e_cmpl16i",
        0x7000_b000 => "e_cmph16i",
        0x7000_b800 => "e_cmphl16i",
        0x7000_c000 => "e_or2i",
        0x7000_c800 => "e_and2i.",
        0x7000_d000 => "e_or2is",
        0x7000_e000 => "e_lis",
        0x7000_e800 => "e_and2is.",
        _ => return Err(Error::Unsupported),
    };
    let test = matches!(code, 0x7000_9800 | 0x7000_a800..=0x7000_b800);
    if test {
        compare(i, 0);
    }
    if matches!(code, 0x7000_8800 | 0x7000_c800 | 0x7000_e800) {
        record(i);
    }
    let (dst, imm) = if code >= 0x7000_c000 {
        (g(t), Imm((a << 11 | low).into()))
    } else {
        let value = u64::from(t << 11 | low);
        (
            g(a),
            if matches!(code, 0x7000_a800 | 0x7000_b800) {
                Imm(value)
            } else {
                Signed(sign(value, 16))
            },
        )
    };
    set(
        i,
        code,
        name,
        &[dst, imm],
        u8::from(code != 0x7000_e000),
        u8::from(!test),
    );
    Ok(())
}

fn extended(i: &mut Instruction<'_>, w: u32, t: u32, a: u32, b: u32) -> Result<()> {
    let code = w & 0xfc00_07ff;
    match w & 0x7ff {
        0x01c | 0x05c => {
            if t & 3 != 0 {
                return Err(Error::Invalid);
            }
            let name = if w & 0x40 == 0 { "e_cmph" } else { "e_cmphl" };
            compare(i, t >> 2);
            set(i, code, name, &[Imm((t >> 2).into()), g(a), g(b)], 6, 0);
        }
        0x020 => {
            if (t | a) & 3 != 0 || b != 0 {
                return Err(Error::Invalid);
            }
            i.effects.read = CR0 >> a;
            i.effects.written = CR0 >> t;
            set(
                i,
                code,
                "e_mcrf",
                &[Imm((t >> 2).into()), Imm((a >> 2).into())],
                0,
                0,
            );
        }
        0x048 if t | a == 0 => {
            set(i, code, "e_sc", &[Imm(b.into())], 0, 0);
            i.flow = Flow::Trap;
        }
        0x070 | 0x071 | 0x230 | 0x231 | 0x270 | 0x271 | 0x470 | 0x471 => {
            let name = match w & 0x7ff {
                0x070 => "e_slwi",
                0x071 => "e_slwi.",
                0x230 => "e_rlw",
                0x231 => "e_rlw.",
                0x270 => "e_rlwi",
                0x271 => "e_rlwi.",
                0x470 => "e_srwi",
                _ => "e_srwi.",
            };
            if w & 1 != 0 {
                record(i);
            }
            let (op, reads) = if code & !1 == 0x7c00_0230 {
                (g(b), 6)
            } else {
                (Imm(b.into()), 2)
            };
            set(i, code, name, &[g(a), g(t), op], reads, 1);
        }
        xo => {
            let name = match xo {
                0x042 => "e_crnor",
                0x102 => "e_crandc",
                0x182 => "e_crxor",
                0x1c2 => "e_crnand",
                0x202 => "e_crand",
                0x242 => "e_creqv",
                0x342 => "e_crorc",
                0x382 => "e_cror",
                _ => return Err(Error::Unsupported),
            };
            i.effects.read = (1 << (31 - a)) | (1 << (31 - b));
            i.effects.written = 1 << (31 - t);
            if a == b {
                match xo {
                    0x102 | 0x182 => i.effects.cleared = i.effects.written,
                    0x242 | 0x342 => i.effects.set = i.effects.written,
                    _ => {}
                }
            }
            set(
                i,
                code,
                name,
                &[Imm(t.into()), Imm(a.into()), Imm(b.into())],
                0,
                0,
            );
        }
    }
    Ok(())
}
