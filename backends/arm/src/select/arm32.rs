//! A32 and T32 / Thumb-16 mnemonic selection rules.
//!
//! Dispatched from [super::select] and [super::select_with] when
//! `p.target == Target::Arm && matches!(p.mode, 16 | 32)`.
use super::Addressing;
use crate::arm32::{
    self, Condition32, Shift32, adr32, prefetch, thumb_imm, thumb_mem, thumb_shift,
};
use crate::{
    A32Data, A32Op, A32Rhs, Instruction, M_PROFILE, Memory, Operand, POST_INDEX, Profile, Result,
    State, WRITEBACK, atomic, branch32, control32, crypto, encode, loops, media, mstate, status,
    thumb16, transfer, validate, vfp,
};
use Operand::{Imm, Index, Mem, Reg, Target as To};
use varcha_core::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Width {
    Auto,
    Narrow,
    Wide,
}

#[derive(Clone, Copy)]
struct Parsed<'a> {
    base: &'a str,
    width: Width,
    cond: Condition32,
    cond_from_name: bool,
}

fn parse_cond(s: &str) -> Option<Condition32> {
    use Condition32::*;
    Some(match s {
        "eq" => Eq,
        "ne" => Ne,
        "cs" | "hs" => Hs,
        "cc" | "lo" => Lo,
        "mi" => Mi,
        "pl" => Pl,
        "vs" => Vs,
        "vc" => Vc,
        "hi" => Hi,
        "ls" => Ls,
        "ge" => Ge,
        "lt" => Lt,
        "gt" => Gt,
        "le" => Le,
        "al" => Al,
        _ => return None,
    })
}

fn lowercase<'a>(name: &str, buf: &'a mut [u8; 24]) -> Result<&'a str> {
    if name.len() > buf.len() || !name.is_ascii() {
        return Err(Error::Unsupported);
    }
    for (dst, src) in buf.iter_mut().zip(name.bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    core::str::from_utf8(&buf[..name.len()]).map_err(|_| Error::Unsupported)
}

fn parse_name<'a>(lower: &'a str, thumb: bool, cc: Option<u8>) -> Result<Parsed<'a>> {
    let (mut base, width) = if let Some(s) = lower.strip_suffix(".n") {
        if !thumb {
            return Err(Error::Unsupported);
        }
        (s, Width::Narrow)
    } else if let Some(s) = lower.strip_suffix(".w") {
        if !thumb {
            return Err(Error::Unsupported);
        }
        (s, Width::Wide)
    } else {
        (lower, Width::Auto)
    };
    let mut cond = match cc {
        None => Condition32::Al,
        Some(c) => Condition32::try_from(c)?,
    };
    let mut cond_from_name = false;
    let suffix = base
        .strip_prefix("b.")
        .or_else(|| (base.len() == 3 && base.starts_with('b')).then(|| &base[1..]));
    if let Some(s) = suffix
        && let Some(parsed) = parse_cond(s)
    {
        if cc.is_some() {
            return Err(Error::Operand);
        }
        cond = parsed;
        cond_from_name = true;
        base = "b";
    }
    Ok(Parsed {
        base,
        width,
        cond,
        cond_from_name,
    })
}

fn shift32(kind: u64) -> Result<Shift32> {
    Ok(match kind {
        0 => Shift32::Lsl,
        1 => Shift32::Lsr,
        2 => Shift32::Asr,
        3 => Shift32::Ror,
        _ => return Err(Error::Operand),
    })
}

fn reg_u8(op: Operand<'_>) -> Result<u8> {
    match op {
        Reg(r @ 0..=15) => Ok(r as u8),
        _ => Err(Error::Operand),
    }
}

fn check_encoded(i: Instruction<'static>, ip: u64) -> Result<Instruction<'static>> {
    if !i.available || !i.bytes.is_empty() {
        return Err(Error::Unsupported);
    }
    let mut out = [0u8; 4];
    encode(&i, ip, &mut out)?;
    Ok(i)
}

fn build_arm(p: Profile, ip: u64, w: u32) -> Result<Instruction<'static>> {
    let mut i = Instruction::new(p, ip, &[], 0, "");
    i.advance = 4;
    arm32::arm(&mut i, w)?;
    check_encoded(i, ip)
}

fn try_thumb16(
    p: Profile,
    ip: u64,
    op: thumb16::Op,
    cc: Condition32,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    op.assemble(p, ip, cc, State::default(), args)
        .and_then(|(i, _)| check_encoded(i, ip))
}

fn allow_fallback(e: Error) -> bool {
    matches!(e, Error::Operand | Error::Range | Error::Alignment)
}

pub(super) fn select_with(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
    addressing: Addressing,
) -> Result<Instruction<'static>> {
    validate(p, ip)?;
    if args.len() > 5 || args.contains(&Operand::None) || cc.is_some_and(|c| c > 14) {
        return Err(Error::Operand);
    }
    if matches!(addressing, Addressing::Index(_, _)) {
        return Err(Error::Operand);
    }
    let thumb = p.mode == 16;
    let mut buf = [0u8; 24];
    let lower = lowercase(name, &mut buf)?;
    let parsed = parse_name(lower, thumb, cc)?;

    // In Thumb mode outside an IT block, only branches may carry a condition.
    if thumb && parsed.cond != Condition32::Al && parsed.base != "b" {
        return Err(Error::Operand);
    }

    // Explicit pre-/post-indexing applies only to transfers.
    if addressing != Addressing::Plain {
        return select_transfer_only(p, ip, parsed, args, addressing)
            .unwrap_or(Err(Error::Unsupported));
    }

    if let Some(res) = select_branch(p, ip, parsed, args) {
        return res;
    }
    if let Some(res) = select_trap(p, ip, parsed, args) {
        return res;
    }
    if let Some(res) = select_control(p, ip, parsed, args) {
        return res;
    }
    if let Some(res) = select_transfer_only(p, ip, parsed, args, addressing) {
        return res;
    }
    if let Some(res) = select_prefetch(p, ip, parsed, args) {
        return res;
    }
    if let Some(res) = select_atomic(p, ip, parsed, args) {
        return res;
    }
    if let Some(res) = select_status(p, ip, parsed, args) {
        return res;
    }
    if let Some(res) = select_crypto(p, ip, parsed, args) {
        return res;
    }
    if thumb && let Some(res) = select_loops(p, ip, parsed, args) {
        return res;
    }
    if let Some(res) = select_mstate(p, ip, parsed, args, addressing) {
        return res;
    }
    if let Some(res) = select_vfp(p, ip, parsed, args, addressing) {
        return res;
    }
    if let Some(res) = select_alu(p, ip, parsed, args) {
        return res;
    }
    if let Some(res) = select_media(p, ip, parsed, args) {
        return res;
    }
    Err(Error::Unsupported)
}

fn select_transfer_only(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
    addressing: Addressing,
) -> Option<Result<Instruction<'static>>> {
    if let Some(res) = select_single_or_pair(p, ip, parsed, args, addressing) {
        return Some(res);
    }
    if let Some(res) = select_block_or_state(p, ip, parsed, args, addressing) {
        return Some(res);
    }
    if let Some(res) = select_unprivileged(p, ip, parsed, args, addressing) {
        return Some(res);
    }
    if addressing != Addressing::Plain {
        if let Some(res) = select_mstate(p, ip, parsed, args, addressing) {
            return Some(res);
        }
        if let Some(res) = select_vfp(p, ip, parsed, args, addressing) {
            return Some(res);
        }
        return Some(Err(Error::Unsupported));
    }
    None
}

// ---------------------------------------------------------------------------
// Branches
// ---------------------------------------------------------------------------

fn select_branch(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    let thumb = p.mode == 16;
    let cc = parsed.cond;
    let w = parsed.width;
    match parsed.base {
        "b" => {
            let [To(target)] = *args else {
                return Some(Err(Error::Operand));
            };
            Some(if !thumb {
                branch32::Op::B
                    .assemble(p, ip, cc, State::default(), To(target))
                    .and_then(|(i, _)| check_encoded(i, ip))
            } else if cc == Condition32::Al {
                match w {
                    Width::Narrow => try_thumb16(p, ip, thumb16::Op::B, Condition32::Al, args),
                    Width::Wide => branch32::Op::BWide
                        .assemble(p, ip, Condition32::Al, State::default(), To(target))
                        .and_then(|(i, _)| check_encoded(i, ip)),
                    Width::Auto => {
                        match try_thumb16(p, ip, thumb16::Op::B, Condition32::Al, args) {
                            Ok(i) => Ok(i),
                            Err(e) if allow_fallback(e) => branch32::Op::BWide
                                .assemble(p, ip, Condition32::Al, State::default(), To(target))
                                .and_then(|(i, _)| check_encoded(i, ip)),
                            Err(e) => Err(e),
                        }
                    }
                }
            } else {
                match w {
                    Width::Narrow => try_thumb16(p, ip, thumb16::Op::BCond, cc, args),
                    Width::Wide => branch32::Op::BCondWide
                        .assemble(p, ip, cc, State::default(), To(target))
                        .and_then(|(i, _)| check_encoded(i, ip)),
                    Width::Auto => match try_thumb16(p, ip, thumb16::Op::BCond, cc, args) {
                        Ok(i) => Ok(i),
                        Err(e) if allow_fallback(e) => branch32::Op::BCondWide
                            .assemble(p, ip, cc, State::default(), To(target))
                            .and_then(|(i, _)| check_encoded(i, ip))
                            .map_err(|we| {
                                if we == Error::Profile && thumb16::baseline(p) {
                                    e
                                } else {
                                    we
                                }
                            }),
                        Err(e) => Err(e),
                    },
                }
            })
        }
        "bl" => {
            if parsed.cond_from_name || (thumb && w == Width::Narrow) {
                return Some(Err(Error::Operand));
            }
            let [To(target)] = *args else {
                return Some(Err(Error::Operand));
            };
            let op = if thumb {
                branch32::Op::BlThumb
            } else {
                branch32::Op::Bl
            };
            Some(
                op.assemble(p, ip, cc, State::default(), To(target))
                    .and_then(|(i, _)| check_encoded(i, ip)),
            )
        }
        "bx" => {
            let [Reg(_)] = *args else {
                return Some(Err(Error::Operand));
            };
            Some(if thumb {
                if w == Width::Wide {
                    Err(Error::Operand)
                } else {
                    try_thumb16(p, ip, thumb16::Op::Bx, Condition32::Al, args)
                }
            } else {
                branch32::Op::Bx
                    .assemble(p, ip, cc, State::default(), args[0])
                    .and_then(|(i, _)| check_encoded(i, ip))
            })
        }
        "blx" => Some(match *args {
            [Reg(_)] => {
                if thumb {
                    if w == Width::Wide {
                        Err(Error::Operand)
                    } else {
                        try_thumb16(p, ip, thumb16::Op::Blx, Condition32::Al, args)
                    }
                } else {
                    branch32::Op::Blx
                        .assemble(p, ip, cc, State::default(), args[0])
                        .and_then(|(i, _)| check_encoded(i, ip))
                }
            }
            [To(target)] => {
                if cc != Condition32::Al || (thumb && w == Width::Narrow) {
                    Err(Error::Operand)
                } else {
                    let op = if thumb {
                        branch32::Op::BlxThumb
                    } else {
                        branch32::Op::BlxImmediate
                    };
                    op.assemble(p, ip, Condition32::Al, State::default(), To(target))
                        .and_then(|(i, _)| check_encoded(i, ip))
                }
            }
            _ => Err(Error::Operand),
        }),
        "bxj" => {
            if thumb && w == Width::Narrow {
                return Some(Err(Error::Operand));
            }
            let [Reg(_)] = *args else {
                return Some(Err(Error::Operand));
            };
            let op = if thumb {
                branch32::Op::BxjThumb
            } else {
                branch32::Op::Bxj
            };
            Some(
                op.assemble(p, ip, cc, State::default(), args[0])
                    .and_then(|(i, _)| check_encoded(i, ip)),
            )
        }
        "cbz" | "cbnz" => {
            if !thumb {
                return Some(Err(Error::Profile));
            }
            if w == Width::Wide {
                return Some(Err(Error::Operand));
            }
            let op = if parsed.base == "cbz" {
                thumb16::Op::Cbz
            } else {
                thumb16::Op::Cbnz
            };
            Some(try_thumb16(p, ip, op, Condition32::Al, args))
        }
        "tbz" | "tbnz" => Some(Err(Error::Profile)),
        "tbb" | "tbh" => {
            if !thumb {
                return Some(Err(Error::Profile));
            }
            if w == Width::Narrow {
                return Some(Err(Error::Operand));
            }
            let halfword = parsed.base == "tbh";
            let [Mem(m)] = *args else {
                return Some(Err(Error::Operand));
            };
            let want_width = if halfword { 16 } else { 8 };
            let want_scale = if halfword { 2 } else { 1 };
            if m.width != want_width
                || m.scale != want_scale
                || m.displacement != 0
                || m.target.is_some()
                || m.base > 15
                || m.index > 15
            {
                return Some(Err(Error::Operand));
            }
            Some(
                transfer::Op::Table {
                    base: m.base as u8,
                    index: m.index as u8,
                    halfword,
                }
                .assemble_thumb(p, ip, State::default())
                .and_then(|(i, _)| check_encoded(i, ip)),
            )
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Traps (SVC, BKPT, UDF)
// ---------------------------------------------------------------------------

fn select_trap(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    let thumb = p.mode == 16;
    let w = parsed.width;
    match parsed.base {
        "svc" => {
            let [Imm(val)] = *args else {
                return Some(Err(Error::Operand));
            };
            Some(if thumb {
                if w == Width::Wide {
                    Err(Error::Operand)
                } else {
                    try_thumb16(p, ip, thumb16::Op::Svc, Condition32::Al, args)
                }
            } else if val > 0x00ff_ffff {
                Err(Error::Range)
            } else {
                build_arm(p, ip, (parsed.cond as u32) << 28 | 0x0f00_0000 | val as u32)
            })
        }
        "bkpt" => {
            if parsed.cond != Condition32::Al {
                return Some(Err(Error::Operand));
            }
            let [Imm(val)] = *args else {
                return Some(Err(Error::Operand));
            };
            Some(if thumb {
                if w == Width::Wide {
                    Err(Error::Operand)
                } else {
                    try_thumb16(p, ip, thumb16::Op::Bkpt, Condition32::Al, args)
                }
            } else if val > 0xffff {
                Err(Error::Range)
            } else {
                let v = val as u32;
                build_arm(p, ip, 0xe120_0070 | (v & 0xfff0) << 4 | (v & 15))
            })
        }
        "udf" => {
            if parsed.cond != Condition32::Al {
                return Some(Err(Error::Operand));
            }
            let [Imm(_)] = *args else {
                return Some(Err(Error::Operand));
            };
            let wide = || {
                media::Op::named("udf")
                    .ok_or(Error::Unsupported)?
                    .from_operands(p, ip, 14, State::default(), args)
                    .and_then(|i| check_encoded(i, ip))
            };
            Some(if !thumb {
                wide()
            } else {
                match w {
                    Width::Narrow => try_thumb16(p, ip, thumb16::Op::Udf, Condition32::Al, args),
                    Width::Wide => wide(),
                    Width::Auto => {
                        match try_thumb16(p, ip, thumb16::Op::Udf, Condition32::Al, args) {
                            Ok(i) => Ok(i),
                            Err(e) if allow_fallback(e) => wide(),
                            Err(e) => Err(e),
                        }
                    }
                }
            })
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Control, hints, barriers, M-profile mainline control
// ---------------------------------------------------------------------------

fn select_control(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    let thumb = p.mode == 16;
    let base = parsed.base;
    // Exception-return SUBS PC, LR, #imm lives in control32; ordinary SUBS is ALU.
    if base == "subs" && !matches!(args, [Reg(15), Reg(14), Imm(_)]) {
        return None;
    }
    if matches!(base, "ssbb" | "pssbb") {
        if !args.is_empty() {
            return Some(Err(Error::Operand));
        }
        if thumb && parsed.width == Width::Narrow {
            return Some(Err(Error::Operand));
        }
        let opt = if base == "ssbb" { 0 } else { 4 };
        let Some(op) = control32::Op::named(p, "dsb", 1) else {
            return Some(Err(Error::Profile));
        };
        return Some(
            control32::assemble(p, ip, parsed.cond, State::default(), op, &[Imm(opt)])
                .and_then(|i| check_encoded(i, ip)),
        );
    }
    let is_barrier = matches!(base, "dmb" | "dsb" | "isb");
    if is_barrier && args.is_empty() {
        if thumb && parsed.width == Width::Narrow {
            return Some(Err(Error::Operand));
        }
        let Some(op) = control32::Op::named(p, base, 1) else {
            return Some(Err(Error::Profile));
        };
        return Some(
            control32::assemble(p, ip, parsed.cond, State::default(), op, &[Imm(15)])
                .and_then(|i| check_encoded(i, ip)),
        );
    }
    if thumb && base == "hint" {
        return Some(match parsed.width {
            Width::Narrow => try_thumb16(p, ip, thumb16::Op::Hint, Condition32::Al, args),
            Width::Wide => control32::Op::named(p, "hint.w", args.len())
                .ok_or(Error::Profile)
                .and_then(|op| {
                    control32::assemble(p, ip, Condition32::Al, State::default(), op, args)
                        .and_then(|i| check_encoded(i, ip))
                }),
            Width::Auto => match try_thumb16(p, ip, thumb16::Op::Hint, Condition32::Al, args) {
                Ok(i) => Ok(i),
                Err(e) if allow_fallback(e) => {
                    let Some(op) = control32::Op::named(p, "hint.w", args.len()) else {
                        return Some(Err(e));
                    };
                    control32::assemble(p, ip, Condition32::Al, State::default(), op, args)
                        .and_then(|i| check_encoded(i, ip))
                }
                Err(e) => Err(e),
            },
        });
    }
    let mut wbuf = [0u8; 24];
    let wide_name = if thumb && base.len() + 2 <= wbuf.len() {
        wbuf[..base.len()].copy_from_slice(base.as_bytes());
        wbuf[base.len()..base.len() + 2].copy_from_slice(b".w");
        core::str::from_utf8(&wbuf[..base.len() + 2]).ok()
    } else {
        None
    };
    let narrow_op = control32::Op::named(p, base, args.len());
    let wide_op = wide_name
        .and_then(|wn| control32::Op::named(p, wn, args.len()))
        .or_else(|| narrow_op.filter(|op| op.code(p).is_some_and(|c| c > 0xffff)));
    let known = narrow_op.is_some()
        || wide_op.is_some()
        || matches!(
            base,
            "nop"
                | "yield"
                | "wfe"
                | "wfi"
                | "sev"
                | "sevl"
                | "esb"
                | "tsb"
                | "csdb"
                | "clrbhb"
                | "dbg"
                | "hint"
                | "sb"
                | "setend"
                | "setpan"
                | "cps"
                | "cpsie"
                | "cpsid"
                | "eret"
                | "hlt"
                | "hvc"
                | "smc"
                | "dcps1"
                | "dcps2"
                | "dcps3"
                | "clrex"
                | "dmb"
                | "dsb"
                | "isb"
                | "dfb"
                | "sg"
                | "bxns"
                | "blxns"
                | "tt"
                | "ttt"
                | "tta"
                | "ttat"
                | "clrm"
                | "bti"
                | "pac"
                | "aut"
                | "pacbti"
                | "autg"
                | "bxaut"
                | "pacg"
        );
    if !known {
        return None;
    }
    let op = if !thumb {
        narrow_op
    } else {
        match parsed.width {
            Width::Narrow => narrow_op.filter(|op| op.code(p).is_some_and(|c| c <= 0xffff)),
            Width::Wide => wide_op,
            Width::Auto => narrow_op.or(wide_op),
        }
    };
    let Some(op) = op else {
        // Distinguish wrong arity (Operand) from unavailable form (Profile).
        let any_arity = (0..=3).any(|a| control32::Op::named(p, base, a).is_some());
        return Some(Err(
            if any_arity || (thumb && parsed.width != Width::Auto) {
                Error::Operand
            } else {
                Error::Profile
            },
        ));
    };
    Some(
        control32::assemble(p, ip, parsed.cond, State::default(), op, args)
            .and_then(|i| check_encoded(i, ip)),
    )
}

// ---------------------------------------------------------------------------
// Scalar integer ALU, shifts, MOVW/MOVT, ADR
// ---------------------------------------------------------------------------

fn a32_alu_op(name: &str) -> Option<(A32Op, bool, bool, bool)> {
    use A32Op::*;
    // (op, set_flags, is_unary, is_test)
    Some(match name {
        "and" => (And, false, false, false),
        "ands" => (And, true, false, false),
        "eor" => (Eor, false, false, false),
        "eors" => (Eor, true, false, false),
        "sub" => (Sub, false, false, false),
        "subs" => (Sub, true, false, false),
        "rsb" => (Rsb, false, false, false),
        "rsbs" => (Rsb, true, false, false),
        "add" => (Add, false, false, false),
        "adds" => (Add, true, false, false),
        "adc" => (Adc, false, false, false),
        "adcs" => (Adc, true, false, false),
        "sbc" => (Sbc, false, false, false),
        "sbcs" => (Sbc, true, false, false),
        "rsc" => (Rsc, false, false, false),
        "rscs" => (Rsc, true, false, false),
        "orr" => (Orr, false, false, false),
        "orrs" => (Orr, true, false, false),
        "bic" => (Bic, false, false, false),
        "bics" => (Bic, true, false, false),
        "mov" => (Mov, false, true, false),
        "movs" => (Mov, true, true, false),
        "mvn" => (Mvn, false, true, false),
        "mvns" => (Mvn, true, true, false),
        "tst" => (Tst, true, false, true),
        "teq" => (Teq, true, false, true),
        "cmp" => (Cmp, true, false, true),
        "cmn" => (Cmn, true, false, true),
        _ => return None,
    })
}

fn shift_alias(name: &str) -> Option<(Option<Shift32>, bool)> {
    Some(match name {
        "lsl" => (Some(Shift32::Lsl), false),
        "lsls" => (Some(Shift32::Lsl), true),
        "lsr" => (Some(Shift32::Lsr), false),
        "lsrs" => (Some(Shift32::Lsr), true),
        "asr" => (Some(Shift32::Asr), false),
        "asrs" => (Some(Shift32::Asr), true),
        "ror" => (Some(Shift32::Ror), false),
        "rors" => (Some(Shift32::Ror), true),
        "rrx" => (None, false),
        "rrxs" => (None, true),
        _ => return None,
    })
}

fn select_alu(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    let thumb = p.mode == 16;
    let base = parsed.base;
    if base == "adr" {
        let [Reg(rd), To(target)] = *args else {
            return Some(Err(Error::Operand));
        };
        let Ok(target32) = u32::try_from(target) else {
            return Some(Err(Error::Range));
        };
        return Some(if !thumb {
            adr32(p, ip, parsed.cond, rd as u8, target32).and_then(|i| check_encoded(i, ip))
        } else {
            let wide = || {
                thumb_imm::assemble(p, ip, State::default(), thumb_imm::Op::Adr, args)
                    .and_then(|i| check_encoded(i, ip))
            };
            match parsed.width {
                Width::Narrow => try_thumb16(p, ip, thumb16::Op::Adr, Condition32::Al, args),
                Width::Wide => wide(),
                Width::Auto => match try_thumb16(p, ip, thumb16::Op::Adr, Condition32::Al, args) {
                    Ok(i) => Ok(i),
                    Err(e) if allow_fallback(e) => wide(),
                    Err(e) => Err(e),
                },
            }
        });
    }
    if matches!(base, "movw" | "movt") {
        if thumb && parsed.width == Width::Narrow {
            return Some(Err(Error::Operand));
        }
        return Some(if !thumb {
            let [Reg(rd), Imm(val)] = *args else {
                return Some(Err(Error::Operand));
            };
            if rd >= 15 {
                return Some(Err(Error::Operand));
            }
            if val > 0xffff {
                return Some(Err(Error::Range));
            }
            let op = if base == "movt" {
                0x0340_0000
            } else {
                0x0300_0000
            };
            let v = val as u32;
            build_arm(
                p,
                ip,
                (parsed.cond as u32) << 28
                    | op
                    | u32::from(rd) << 12
                    | (v & 0xf000) << 4
                    | (v & 0xfff),
            )
        } else {
            let op = if base == "movt" {
                thumb_imm::Op::Movt
            } else {
                thumb_imm::Op::Movw
            };
            thumb_imm::assemble(p, ip, State::default(), op, args)
                .and_then(|i| check_encoded(i, ip))
        });
    }
    if matches!(base, "addw" | "subw") {
        if !thumb || parsed.width == Width::Narrow {
            return Some(Err(if thumb {
                Error::Operand
            } else {
                Error::Profile
            }));
        }
        let op = if base == "addw" {
            thumb_imm::Op::Addw
        } else {
            thumb_imm::Op::Subw
        };
        return Some(
            thumb_imm::assemble(p, ip, State::default(), op, args)
                .and_then(|i| check_encoded(i, ip)),
        );
    }
    if !thumb {
        return select_a32_alu(p, ip, parsed, args);
    }
    select_thumb_alu(p, ip, parsed, args)
}

fn parse_a32_rhs(rest: &[Operand<'_>]) -> Result<A32Rhs> {
    Ok(match *rest {
        [Imm(v)] => A32Rhs::Immediate(u32::try_from(v).map_err(|_| Error::Range)?),
        [Reg(m)] => A32Rhs::Reg(u8::try_from(m).map_err(|_| Error::Operand)?),
        [Reg(m), Imm(kind), Imm(amt)] => {
            let m = u8::try_from(m).map_err(|_| Error::Operand)?;
            let kind = shift32(kind)?;
            let amt = u8::try_from(amt).map_err(|_| Error::Range)?;
            if kind == Shift32::Ror && amt == 0 {
                A32Rhs::Rrx(m)
            } else {
                A32Rhs::Shifted(m, kind, amt)
            }
        }
        [Reg(m), Imm(kind), Reg(rs)] => A32Rhs::ByRegister(
            u8::try_from(m).map_err(|_| Error::Operand)?,
            shift32(kind)?,
            u8::try_from(rs).map_err(|_| Error::Operand)?,
        ),
        _ => return Err(Error::Operand),
    })
}

fn select_a32_alu(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    let base = parsed.base;
    if let Some((kind, set_flags)) = shift_alias(base) {
        let data = match (kind, args) {
            (None, [d, m]) => (|| {
                Ok(A32Data {
                    op: A32Op::Mov,
                    set_flags,
                    rd: Some(reg_u8(*d)?),
                    rn: None,
                    rhs: A32Rhs::Rrx(reg_u8(*m)?),
                })
            })(),
            (Some(k), [d, m, Imm(amt)]) => (|| {
                let rd = reg_u8(*d)?;
                let rm = reg_u8(*m)?;
                let amt = u8::try_from(*amt).map_err(|_| Error::Range)?;
                let rhs = if k == Shift32::Lsl && amt == 0 {
                    A32Rhs::Reg(rm)
                } else {
                    A32Rhs::Shifted(rm, k, amt)
                };
                Ok(A32Data {
                    op: A32Op::Mov,
                    set_flags,
                    rd: Some(rd),
                    rn: None,
                    rhs,
                })
            })(),
            (Some(k), [d, m, Reg(_)]) => (|| {
                Ok(A32Data {
                    op: A32Op::Mov,
                    set_flags,
                    rd: Some(reg_u8(*d)?),
                    rn: None,
                    rhs: A32Rhs::ByRegister(reg_u8(*m)?, k, reg_u8(args[2])?),
                })
            })(),
            _ => Err(Error::Operand),
        };
        return Some(
            data.and_then(|d| d.assemble(p, ip, parsed.cond))
                .and_then(|i| check_encoded(i, ip)),
        );
    }
    let (op, set_flags, unary, test) = a32_alu_op(base)?;
    let built = (|| {
        let (rd, rn, rest) = if test {
            let Some((n, rest)) = args.split_first() else {
                return Err(Error::Operand);
            };
            (None, Some(reg_u8(*n)?), rest)
        } else if unary {
            let Some((d, rest)) = args.split_first() else {
                return Err(Error::Operand);
            };
            (Some(reg_u8(*d)?), None, rest)
        } else {
            let [d, n, rest @ ..] = args else {
                return Err(Error::Operand);
            };
            (Some(reg_u8(*d)?), Some(reg_u8(*n)?), rest)
        };
        let rhs = parse_a32_rhs(rest)?;
        let i = A32Data {
            op,
            set_flags,
            rd,
            rn,
            rhs,
        }
        .assemble(p, ip, parsed.cond)?;
        debug_assert_eq!(i.effects.written != 0, set_flags);
        check_encoded(i, ip)
    })();
    Some(built)
}

fn verify_thumb_flags(i: Instruction<'static>, sets_flags: bool) -> Result<Instruction<'static>> {
    if (i.effects.written != 0) != sets_flags {
        return Err(Error::Operand);
    }
    Ok(i)
}

fn try_thumb16_alu(
    p: Profile,
    ip: u64,
    op: thumb16::Op,
    args: &[Operand<'_>],
    sets_flags: bool,
) -> Result<Instruction<'static>> {
    let i = try_thumb16(p, ip, op, Condition32::Al, args)?;
    verify_thumb_flags(i, sets_flags)
}

fn thumb_imm_op(name: &str) -> Option<(thumb_imm::Op, bool)> {
    use thumb_imm::Op::*;
    Some(match name {
        "and" => (And, false),
        "ands" => (Ands, true),
        "tst" => (Tst, true),
        "bic" => (Bic, false),
        "bics" => (Bics, true),
        "orr" => (Orr, false),
        "orrs" => (Orrs, true),
        "mov" => (Mov, false),
        "movs" => (Movs, true),
        "orn" => (Orn, false),
        "orns" => (Orns, true),
        "mvn" => (Mvn, false),
        "mvns" => (Mvns, true),
        "eor" => (Eor, false),
        "eors" => (Eors, true),
        "teq" => (Teq, true),
        "add" => (Add, false),
        "adds" => (Adds, true),
        "cmn" => (Cmn, true),
        "adc" => (Adc, false),
        "adcs" => (Adcs, true),
        "sbc" => (Sbc, false),
        "sbcs" => (Sbcs, true),
        "sub" => (Sub, false),
        "subs" => (Subs, true),
        "cmp" => (Cmp, true),
        "rsb" => (Rsb, false),
        "rsbs" => (Rsbs, true),
        _ => return None,
    })
}

fn thumb_shift_op(name: &str) -> Option<(thumb_shift::Op, bool)> {
    use thumb_shift::Op::*;
    Some(match name {
        "and" => (And, false),
        "ands" => (Ands, true),
        "tst" => (Tst, true),
        "bic" => (Bic, false),
        "bics" => (Bics, true),
        "orr" => (Orr, false),
        "orrs" => (Orrs, true),
        "mov" => (Mov, false),
        "movs" => (Movs, true),
        "orn" => (Orn, false),
        "orns" => (Orns, true),
        "mvn" => (Mvn, false),
        "mvns" => (Mvns, true),
        "eor" => (Eor, false),
        "eors" => (Eors, true),
        "teq" => (Teq, true),
        "add" => (Add, false),
        "adds" => (Adds, true),
        "cmn" => (Cmn, true),
        "adc" => (Adc, false),
        "adcs" => (Adcs, true),
        "sbc" => (Sbc, false),
        "sbcs" => (Sbcs, true),
        "sub" => (Sub, false),
        "subs" => (Subs, true),
        "cmp" => (Cmp, true),
        "rsb" => (Rsb, false),
        "rsbs" => (Rsbs, true),
        _ => return None,
    })
}

fn select_thumb_alu(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    let base = parsed.base;
    let w = parsed.width;

    // Shift aliases (lsl/lsls/lsr/lsrs/asr/asrs/ror/rors/rrx/rrxs).
    if let Some((kind, sets_flags)) = shift_alias(base) {
        return Some(select_thumb_shift_alias(
            p, ip, base, w, kind, sets_flags, args,
        ));
    }

    // muls narrow alias (3-operand with rd == rm, sets N/Z); non-S mul is media.
    if base == "muls" {
        let [Reg(d), Reg(n), Reg(m)] = *args else {
            return Some(Err(Error::Operand));
        };
        if d != m || w == Width::Wide {
            return Some(Err(Error::Operand));
        }
        return Some(try_thumb16_alu(
            p,
            ip,
            thumb16::Op::Mul,
            &[Reg(d), Reg(n), Reg(d)],
            true,
        ));
    }

    let (imm_op, sets_flags) = thumb_imm_op(base)?;
    let (shift_op, _) = thumb_shift_op(base)?;
    let last_is_imm = matches!(args.last(), Some(Imm(_))) && args.len() <= 3;

    // Collect candidate narrow Thumb-16 ops matching the exact mnemonic and arity.
    let narrow_candidates: &[thumb16::Op] = match (base, args) {
        ("add", [_, Reg(13), Imm(_)]) => &[thumb16::Op::AddSpImm],
        ("add", [_, Imm(_)]) => &[thumb16::Op::AddSp],
        ("add", [_, _]) => &[thumb16::Op::AddReg],
        ("add", [_, Reg(13), _]) => &[thumb16::Op::AddReg],
        ("adds", [_, _, Imm(_)]) => &[thumb16::Op::AddImm3],
        ("adds", [_, Imm(_)]) => &[thumb16::Op::AddImm8],
        ("adds", [_, _, Reg(_)]) => &[thumb16::Op::AddLow],
        ("sub", [_, Imm(_)]) => &[thumb16::Op::SubSp],
        ("subs", [_, _, Imm(_)]) => &[thumb16::Op::SubImm3],
        ("subs", [_, Imm(_)]) => &[thumb16::Op::SubImm8],
        ("subs", [_, _, Reg(_)]) => &[thumb16::Op::SubLow],
        ("mov", [_, Reg(_)]) => &[thumb16::Op::MovReg],
        ("movs", [_, Imm(_)]) => &[thumb16::Op::MovImm],
        ("movs", [_, Reg(_)]) => &[thumb16::Op::LslImm],
        ("cmp", [_, Imm(_)]) => &[thumb16::Op::CmpImm],
        ("cmp", [_, Reg(_)]) => &[thumb16::Op::CmpLow, thumb16::Op::CmpHigh],
        ("cmn", [_, Reg(_)]) => &[thumb16::Op::Cmn],
        ("tst", [_, Reg(_)]) => &[thumb16::Op::Tst],
        ("ands", [_, Reg(_)]) => &[thumb16::Op::And],
        ("eors", [_, Reg(_)]) => &[thumb16::Op::Eor],
        ("adcs", [_, Reg(_)]) => &[thumb16::Op::Adc],
        ("sbcs", [_, Reg(_)]) => &[thumb16::Op::Sbc],
        ("rsbs", [_, _, Imm(_)]) => &[thumb16::Op::Rsb],
        ("orrs", [_, Reg(_)]) => &[thumb16::Op::Orr],
        ("bics", [_, Reg(_)]) => &[thumb16::Op::Bic],
        ("mvns", [_, Reg(_)]) => &[thumb16::Op::Mvn],
        _ => &[],
    };

    if w != Width::Wide {
        let mut last_err = None;
        for &op in narrow_candidates {
            match try_thumb16_alu(p, ip, op, args, sets_flags) {
                Ok(i) => return Some(Ok(i)),
                Err(e) => last_err = Some(e),
            }
        }
        if w == Width::Narrow {
            return Some(Err(last_err.unwrap_or(Error::Operand)));
        }
    }

    // Wide Thumb immediate or shifted-register form.
    if last_is_imm {
        let wide = thumb_imm::assemble(p, ip, State::default(), imm_op, args)
            .and_then(|i| check_encoded(i, ip))
            .and_then(|i| verify_thumb_flags(i, sets_flags));
        let wide = match (wide, base) {
            (Err(Error::Range), "add") => {
                thumb_imm::assemble(p, ip, State::default(), thumb_imm::Op::Addw, args)
                    .and_then(|i| check_encoded(i, ip))
                    .and_then(|i| verify_thumb_flags(i, sets_flags))
            }
            (Err(Error::Range), "sub") => {
                thumb_imm::assemble(p, ip, State::default(), thumb_imm::Op::Subw, args)
                    .and_then(|i| check_encoded(i, ip))
                    .and_then(|i| verify_thumb_flags(i, sets_flags))
            }
            (Err(Error::Range), "mov") => {
                thumb_imm::assemble(p, ip, State::default(), thumb_imm::Op::Movw, args)
                    .and_then(|i| check_encoded(i, ip))
                    .and_then(|i| verify_thumb_flags(i, sets_flags))
            }
            (other, _) => other,
        };
        return Some(wide);
    }

    Some(
        thumb_shift::assemble(p, ip, State::default(), shift_op, args)
            .and_then(|i| check_encoded(i, ip))
            .and_then(|i| verify_thumb_flags(i, sets_flags)),
    )
}

fn select_thumb_shift_alias(
    p: Profile,
    ip: u64,
    base: &str,
    w: Width,
    kind: Option<Shift32>,
    sets_flags: bool,
    args: &[Operand<'_>],
) -> Result<Instruction<'static>> {
    match (kind, args) {
        (None, [d, m]) => {
            if w == Width::Narrow {
                return Err(Error::Operand);
            }
            let op = if sets_flags {
                thumb_shift::Op::Movs
            } else {
                thumb_shift::Op::Mov
            };
            thumb_shift::assemble(p, ip, State::default(), op, &[*d, *m, Imm(3), Imm(0)])
                .and_then(|i| check_encoded(i, ip))
                .and_then(|i| verify_thumb_flags(i, sets_flags))
        }
        (Some(k), [d, m, Imm(amt)]) => {
            if sets_flags && w != Width::Wide && k != Shift32::Ror {
                let narrow = match k {
                    Shift32::Lsl => thumb16::Op::LslImm,
                    Shift32::Lsr => thumb16::Op::LsrImm,
                    Shift32::Asr => thumb16::Op::AsrImm,
                    Shift32::Ror => unreachable!(),
                };
                match try_thumb16_alu(p, ip, narrow, args, true) {
                    Ok(i) => return Ok(i),
                    Err(e) if w == Width::Narrow || !allow_fallback(e) => return Err(e),
                    Err(_) => {}
                }
            } else if w == Width::Narrow {
                return Err(Error::Operand);
            }
            let op = if sets_flags {
                thumb_shift::Op::Movs
            } else {
                thumb_shift::Op::Mov
            };
            let shifted = [*d, *m, Imm(k as u64), Imm(*amt)];
            let ops: &[Operand<'_>] = if k == Shift32::Lsl && *amt == 0 {
                &[*d, *m]
            } else {
                &shifted
            };
            thumb_shift::assemble(p, ip, State::default(), op, ops)
                .and_then(|i| check_encoded(i, ip))
                .and_then(|i| verify_thumb_flags(i, sets_flags))
        }
        (Some(k), [_, Reg(_)]) => {
            if !sets_flags || w == Width::Wide {
                return Err(Error::Operand);
            }
            let narrow = match k {
                Shift32::Lsl => thumb16::Op::LslReg,
                Shift32::Lsr => thumb16::Op::LsrReg,
                Shift32::Asr => thumb16::Op::AsrReg,
                Shift32::Ror => thumb16::Op::Ror,
            };
            try_thumb16_alu(p, ip, narrow, args, true)
        }
        (Some(_), [_, Reg(_), Reg(_)]) => {
            if w == Width::Narrow {
                return Err(Error::Operand);
            }
            let op = media::Op::named(base).ok_or(Error::Unsupported)?;
            let i = op.from_operands(p, ip, 14, State::default(), args)?;
            verify_thumb_flags(check_encoded(i, ip)?, sets_flags)
        }
        _ => Err(Error::Operand),
    }
}

// ---------------------------------------------------------------------------
// Media, multiply, divide, bitfield, saturation, extend
// ---------------------------------------------------------------------------

fn narrow_media_op(name: &str) -> Option<thumb16::Op> {
    use thumb16::Op::*;
    Some(match name {
        "rev" => Rev,
        "rev16" => Rev16,
        "revsh" => Revsh,
        "sxth" => Sxth,
        "sxtb" => Sxtb,
        "uxth" => Uxth,
        "uxtb" => Uxtb,
        _ => return None,
    })
}

fn select_a32_mul_flags(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    let (opc, arity, is_long) = match parsed.base {
        "muls" => (1u32, 3, false),
        "mlas" => (3, 4, false),
        "umulls" => (9, 4, true),
        "umlals" => (11, 4, true),
        "smulls" => (13, 4, true),
        "smlals" => (15, 4, true),
        _ => return None,
    };
    if args.len() != arity {
        return Some(Err(Error::Operand));
    }
    Some((|| {
        let cond = (parsed.cond as u32) << 28;
        let bits = if is_long {
            let (lo, hi, n, m) = (
                reg_u8(args[0])?,
                reg_u8(args[1])?,
                reg_u8(args[2])?,
                reg_u8(args[3])?,
            );
            u32::from(lo) << 12 | u32::from(hi) << 16 | u32::from(n) | u32::from(m) << 8
        } else {
            let (d, n, m) = (reg_u8(args[0])?, reg_u8(args[1])?, reg_u8(args[2])?);
            let a = if arity == 4 { reg_u8(args[3])? } else { 0 };
            u32::from(d) << 16 | u32::from(n) | u32::from(m) << 8 | u32::from(a) << 12
        };
        build_arm(p, ip, cond | opc << 20 | 0x90 | bits)
    })())
}

fn select_media(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    let thumb = p.mode == 16;
    if !thumb && let Some(res) = select_a32_mul_flags(p, ip, parsed, args) {
        return Some(res);
    }
    let op = media::Op::named(parsed.base)?;
    if thumb
        && let Some(narrow) = narrow_media_op(parsed.base)
        && args.len() == 2
    {
        let is_ext = matches!(parsed.base, "sxth" | "sxtb" | "uxth" | "uxtb");
        let wide = || {
            let ext_args = [args[0], args[1], Imm(0)];
            let use_args = if is_ext { &ext_args[..] } else { args };
            op.from_operands(p, ip, 14, State::default(), use_args)
                .and_then(|i| check_encoded(i, ip))
        };
        return Some(match parsed.width {
            Width::Narrow => try_thumb16(p, ip, narrow, Condition32::Al, args),
            Width::Wide => wide(),
            Width::Auto => match try_thumb16(p, ip, narrow, Condition32::Al, args) {
                Ok(i) => Ok(i),
                Err(e) if allow_fallback(e) => wide(),
                Err(e) => Err(e),
            },
        });
    }
    if thumb && parsed.width == Width::Narrow {
        return Some(Err(Error::Operand));
    }
    Some(
        op.from_operands(p, ip, parsed.cond as u8, State::default(), args)
            .and_then(|i| check_encoded(i, ip)),
    )
}

// ---------------------------------------------------------------------------
// Memory transfers (single, pair, unprivileged, block/state)
// ---------------------------------------------------------------------------

fn single_kind(name: &str) -> Option<(thumb_mem::Kind, bool, bool)> {
    use thumb_mem::Kind::*;
    // (kind, load, extra_halfword_or_signed)
    Some(match name {
        "ldr" => (Ldr, true, false),
        "ldrb" => (Ldrb, true, false),
        "ldrh" => (Ldrh, true, true),
        "ldrsb" => (Ldrsb, true, true),
        "ldrsh" => (Ldrsh, true, true),
        "str" => (Str, false, false),
        "strb" => (Strb, false, false),
        "strh" => (Strh, false, true),
        _ => return None,
    })
}

fn check_addressing_mods(i: &Instruction<'_>, addressing: Addressing) -> Result<()> {
    let want_wb = addressing != Addressing::Plain;
    let want_post = addressing == Addressing::PostIndex;
    if (i.modifiers & WRITEBACK != 0) != want_wb || (i.modifiers & POST_INDEX != 0) != want_post {
        return Err(Error::Operand);
    }
    Ok(())
}

fn select_single_or_pair(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
    addressing: Addressing,
) -> Option<Result<Instruction<'static>>> {
    let thumb = p.mode == 16;
    if matches!(parsed.base, "ldrd" | "strd") {
        return Some(select_pair(p, ip, parsed, args, addressing));
    }
    let (kind, load, extra) = single_kind(parsed.base)?;
    Some(if thumb {
        select_thumb_single(p, ip, parsed, kind, load, args, addressing)
    } else {
        select_a32_single(p, ip, parsed, kind, load, extra, args, addressing)
    })
}

fn extract_literal(op: Operand<'_>, expected_width: u16, allow_mem: bool) -> Option<Result<u32>> {
    match op {
        To(target) => Some(u32::try_from(target).map_err(|_| Error::Range)),
        Mem(m) if allow_mem && m.target.is_some() => {
            if m.base != 15 || m.displacement != 0 || m.scale != 0 || m.width != expected_width {
                return Some(Err(Error::Operand));
            }
            Some(u32::try_from(m.target.unwrap()).map_err(|_| Error::Range))
        }
        _ => None,
    }
}

fn select_thumb_single(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    kind: thumb_mem::Kind,
    load: bool,
    args: &[Operand<'_>],
    addressing: Addressing,
) -> Result<Instruction<'static>> {
    let w = parsed.width;
    let want_width = u16::from(kind.bytes()) * 8;
    let (rt, addr_op, shift_pair) = match *args {
        [Reg(rt), addr_op] if rt < 16 => (rt as u8, addr_op, None),
        [Reg(rt), addr_op, Imm(k), Imm(amt)] if rt < 16 => (rt as u8, addr_op, Some((k, amt))),
        _ => return Err(Error::Operand),
    };

    // Literal load (PC-relative target).
    if let Some(target_res) = extract_literal(addr_op, want_width, true) {
        if !load || addressing != Addressing::Plain || shift_pair.is_some() {
            return Err(Error::Operand);
        }
        let target = target_res?;
        let lit_mem = Mem(Memory {
            base: 15,
            width: want_width,
            target: Some(u64::from(target)),
            ..Memory::default()
        });
        let try_narrow = || -> Result<Instruction<'static>> {
            if kind != thumb_mem::Kind::Ldr {
                return Err(Error::Operand);
            }
            try_thumb16(
                p,
                ip,
                thumb16::Op::LdrLiteral,
                Condition32::Al,
                &[Reg(u16::from(rt)), lit_mem],
            )
        };
        let wide = || {
            thumb_mem::Op {
                kind,
                rt,
                rt2: None,
                address: thumb_mem::Address::Literal { target },
            }
            .assemble(p, ip, State::default())
            .and_then(|i| check_encoded(i, ip))
        };
        return match w {
            Width::Narrow => try_narrow(),
            Width::Wide => wide(),
            Width::Auto => match try_narrow() {
                Ok(i) => Ok(i),
                Err(e) if allow_fallback(e) => wide(),
                Err(e) => Err(e),
            },
        };
    }

    let Mem(m) = addr_op else {
        return Err(Error::Operand);
    };
    if m.width != want_width || m.base >= 15 {
        return Err(Error::Operand);
    }
    let indexed = m.scale != 0 || m.index != 0 || shift_pair.is_some();
    if indexed {
        if addressing != Addressing::Plain || m.displacement != 0 || m.index >= 15 {
            return Err(Error::Operand);
        }
        let lsl = match shift_pair {
            None => 0,
            Some((0, amt @ 1..=3)) => amt as u8,
            Some((0, 0)) => 0,
            Some(_) => return Err(Error::Operand),
        };
        if m.scale != 0 && m.scale != 1 {
            return Err(Error::Operand);
        }
        let try_narrow = || -> Result<Instruction<'static>> {
            if lsl != 0 {
                return Err(Error::Operand);
            }
            let narrow = match kind {
                thumb_mem::Kind::Str => thumb16::Op::StrReg,
                thumb_mem::Kind::Strh => thumb16::Op::StrhReg,
                thumb_mem::Kind::Strb => thumb16::Op::StrbReg,
                thumb_mem::Kind::Ldrsb => thumb16::Op::LdrsbReg,
                thumb_mem::Kind::Ldr => thumb16::Op::LdrReg,
                thumb_mem::Kind::Ldrh => thumb16::Op::LdrhReg,
                thumb_mem::Kind::Ldrb => thumb16::Op::LdrbReg,
                thumb_mem::Kind::Ldrsh => thumb16::Op::LdrshReg,
                _ => return Err(Error::Operand),
            };
            let mut nm = m;
            nm.scale = 0;
            try_thumb16(
                p,
                ip,
                narrow,
                Condition32::Al,
                &[Reg(u16::from(rt)), Mem(nm)],
            )
        };
        let wide = || {
            thumb_mem::Op {
                kind,
                rt,
                rt2: None,
                address: thumb_mem::Address::Register {
                    base: m.base as u8,
                    index: m.index as u8,
                    lsl,
                },
            }
            .assemble(p, ip, State::default())
            .and_then(|i| check_encoded(i, ip))
        };
        return match w {
            Width::Narrow => try_narrow(),
            Width::Wide => wide(),
            Width::Auto => match try_narrow() {
                Ok(i) => Ok(i),
                Err(e) if allow_fallback(e) => wide(),
                Err(e) => Err(e),
            },
        };
    }

    if m.scale != 0 {
        return Err(Error::Operand);
    }
    let displacement = i32::try_from(m.displacement).map_err(|_| Error::Range)?;
    let try_narrow = || -> Result<Instruction<'static>> {
        if addressing != Addressing::Plain {
            return Err(Error::Operand);
        }
        let narrow = if m.base == 13 && kind == thumb_mem::Kind::Str {
            thumb16::Op::StrSp
        } else if m.base == 13 && kind == thumb_mem::Kind::Ldr {
            thumb16::Op::LdrSp
        } else {
            match kind {
                thumb_mem::Kind::Str => thumb16::Op::Str,
                thumb_mem::Kind::Ldr => thumb16::Op::Ldr,
                thumb_mem::Kind::Strb => thumb16::Op::Strb,
                thumb_mem::Kind::Ldrb => thumb16::Op::Ldrb,
                thumb_mem::Kind::Strh => thumb16::Op::Strh,
                thumb_mem::Kind::Ldrh => thumb16::Op::Ldrh,
                _ => return Err(Error::Operand),
            }
        };
        try_thumb16(
            p,
            ip,
            narrow,
            Condition32::Al,
            &[Reg(u16::from(rt)), Mem(m)],
        )
    };
    let wide = || {
        let base = m.base as u8;
        let address = match addressing {
            Addressing::Plain => thumb_mem::Address::Offset { base, displacement },
            Addressing::PreIndex => thumb_mem::Address::Pre { base, displacement },
            Addressing::PostIndex => thumb_mem::Address::Post { base, displacement },
            Addressing::Index(_, _) => return Err(Error::Operand),
        };
        let i = thumb_mem::Op {
            kind,
            rt,
            rt2: None,
            address,
        }
        .assemble(p, ip, State::default())?;
        check_addressing_mods(&i, addressing)?;
        check_encoded(i, ip)
    };
    match w {
        Width::Narrow => try_narrow(),
        Width::Wide => wide(),
        Width::Auto => match try_narrow() {
            Ok(i) => Ok(i),
            Err(e) if allow_fallback(e) => wide(),
            Err(e) => Err(e),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn select_a32_single(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    kind: thumb_mem::Kind,
    load: bool,
    extra: bool,
    args: &[Operand<'_>],
    addressing: Addressing,
) -> Result<Instruction<'static>> {
    let want_width = u16::from(kind.bytes()) * 8;
    let (rt, addr_op, shift_pair) = match *args {
        [Reg(rt), addr_op] if rt < 16 => (rt as u8, addr_op, None),
        [Reg(rt), addr_op, Imm(k), Imm(amt)] if rt < 16 => (rt as u8, addr_op, Some((k, amt))),
        _ => return Err(Error::Operand),
    };
    let cond = (parsed.cond as u32) << 28;
    let (p_bit, w_bit) = match addressing {
        Addressing::Plain => (1u32, 0u32),
        Addressing::PreIndex => (1, 1),
        Addressing::PostIndex => (0, 0),
        Addressing::Index(_, _) => return Err(Error::Operand),
    };
    let base_bits = if extra {
        let op2 = match kind {
            thumb_mem::Kind::Strh | thumb_mem::Kind::Ldrh => 1u32,
            thumb_mem::Kind::Ldrsb => 2,
            thumb_mem::Kind::Ldrsh => 3,
            _ => return Err(Error::Operand),
        };
        0x0000_0090 | u32::from(load) << 20 | op2 << 5
    } else {
        let byte = kind == thumb_mem::Kind::Ldrb || kind == thumb_mem::Kind::Strb;
        0x0400_0000 | u32::from(byte) << 22 | u32::from(load) << 20
    };

    // Literal load (PC-relative target).
    if let Some(target_res) = extract_literal(addr_op, want_width, true) {
        if !load || addressing != Addressing::Plain || shift_pair.is_some() {
            return Err(Error::Operand);
        }
        let target = target_res?;
        let pc = (ip as u32).wrapping_add(8);
        let off = target.wrapping_sub(pc) as i32 as i64;
        let max = if extra { 255 } else { 4095 };
        if off.unsigned_abs() > max {
            return Err(Error::Range);
        }
        let abs = off.unsigned_abs() as u32;
        let u = u32::from(off >= 0);
        let imm_bits = if extra {
            1 << 22 | (abs & 0xf0) << 4 | (abs & 0x0f)
        } else {
            abs
        };
        let w = cond | base_bits | 1 << 24 | u << 23 | 15 << 16 | u32::from(rt) << 12 | imm_bits;
        return build_arm(p, ip, w);
    }

    let Mem(m) = addr_op else {
        return Err(Error::Operand);
    };
    if m.width != want_width || m.base >= 15 {
        return Err(Error::Operand);
    }
    let indexed = m.scale != 0 || m.index != 0 || shift_pair.is_some();
    let w = if indexed {
        if m.displacement != 0 || m.index >= 15 || (m.scale != 0 && m.scale != 1) {
            return Err(Error::Operand);
        }
        let shift_bits = match shift_pair {
            None => 0u32,
            Some((k, amt)) => {
                if extra {
                    return Err(Error::Operand);
                }
                let kind = shift32(k)?;
                let valid = match kind {
                    Shift32::Lsl | Shift32::Ror => amt <= 31,
                    Shift32::Lsr | Shift32::Asr => (1..=32).contains(&amt),
                };
                if !valid {
                    return Err(Error::Range);
                }
                (kind as u32) << 5 | ((amt as u32) & 31) << 7
            }
        };
        cond | base_bits
            | u32::from(!extra) << 25
            | p_bit << 24
            | 1 << 23
            | w_bit << 21
            | u32::from(m.base) << 16
            | u32::from(rt) << 12
            | shift_bits
            | u32::from(m.index)
    } else {
        let max = if extra { 255 } else { 4095 };
        if m.displacement.unsigned_abs() > max {
            return Err(Error::Range);
        }
        let abs = m.displacement.unsigned_abs() as u32;
        let u = u32::from(m.displacement >= 0);
        let imm_bits = if extra {
            1 << 22 | (abs & 0xf0) << 4 | (abs & 0x0f)
        } else {
            abs
        };
        cond | base_bits
            | p_bit << 24
            | u << 23
            | w_bit << 21
            | u32::from(m.base) << 16
            | u32::from(rt) << 12
            | imm_bits
    };
    let i = build_arm(p, ip, w)?;
    check_addressing_mods(&i, addressing)?;
    Ok(i)
}

fn select_pair(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
    addressing: Addressing,
) -> Result<Instruction<'static>> {
    let thumb = p.mode == 16;
    if thumb && parsed.width == Width::Narrow {
        return Err(Error::Operand);
    }
    let load = parsed.base == "ldrd";
    let [Reg(first), Reg(second), addr_op] = *args else {
        return Err(Error::Operand);
    };
    if first >= 16 || second >= 16 {
        return Err(Error::Operand);
    }
    let op = if let Some(target_res) = extract_literal(addr_op, 64, true) {
        if !load || addressing != Addressing::Plain {
            return Err(Error::Operand);
        }
        transfer::Op::PairLiteral {
            first: first as u8,
            second: second as u8,
            target: target_res?,
        }
    } else {
        let Mem(m) = addr_op else {
            return Err(Error::Operand);
        };
        if m.width != 64 || m.base >= 15 {
            return Err(Error::Operand);
        }
        let index = match addressing {
            Addressing::Plain => transfer::Index::Offset,
            Addressing::PreIndex => transfer::Index::Pre,
            Addressing::PostIndex => transfer::Index::Post,
            Addressing::Index(_, _) => return Err(Error::Operand),
        };
        let offset = if m.scale != 0 || m.index != 0 {
            if thumb || m.displacement != 0 || m.index >= 15 || (m.scale != 0 && m.scale != 1) {
                return Err(Error::Operand);
            }
            transfer::Offset::Register {
                index: m.index as u8,
                subtract: false,
                shift: Shift32::Lsl,
                amount: 0,
            }
        } else {
            transfer::Offset::Immediate(i32::try_from(m.displacement).map_err(|_| Error::Range)?)
        };
        transfer::Op::Pair {
            load,
            first: first as u8,
            second: second as u8,
            base: m.base as u8,
            index,
            offset,
        }
    };
    let i = if thumb {
        op.assemble_thumb(p, ip, State::default())?.0
    } else {
        op.assemble(p, ip, parsed.cond)?
    };
    check_addressing_mods(&i, addressing)?;
    check_encoded(i, ip)
}

fn select_unprivileged(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
    addressing: Addressing,
) -> Option<Result<Instruction<'static>>> {
    use transfer::Unprivileged::*;
    let (op, width) = match parsed.base {
        "ldrt" => (Ldrt, 32),
        "ldrbt" => (Ldrbt, 8),
        "ldrht" => (Ldrht, 16),
        "ldrsbt" => (Ldrsbt, 8),
        "ldrsht" => (Ldrsht, 16),
        "strt" => (Strt, 32),
        "strbt" => (Strbt, 8),
        "strht" => (Strht, 16),
        _ => return None,
    };
    if addressing != Addressing::Plain {
        return Some(Err(Error::Operand));
    }
    let thumb = p.mode == 16;
    if thumb && parsed.width == Width::Narrow {
        return Some(Err(Error::Operand));
    }
    Some((|| {
        let (rt, addr_op, shift_pair) = match *args {
            [Reg(rt), addr_op] if rt < 15 => (rt as u8, addr_op, None),
            [Reg(rt), addr_op, Imm(k), Imm(amt)] if rt < 15 => (rt as u8, addr_op, Some((k, amt))),
            _ => return Err(Error::Operand),
        };
        let Mem(m) = addr_op else {
            return Err(Error::Operand);
        };
        if m.width != width || m.base >= 15 || m.target.is_some() {
            return Err(Error::Operand);
        }
        let offset = if m.scale != 0 || m.index != 0 || shift_pair.is_some() {
            if thumb || m.displacement != 0 || m.index >= 15 || (m.scale != 0 && m.scale != 1) {
                return Err(Error::Operand);
            }
            let (shift, amount) = match shift_pair {
                None => (Shift32::Lsl, 0),
                Some((k, amt)) => (shift32(k)?, u8::try_from(amt).map_err(|_| Error::Range)?),
            };
            transfer::Offset::Register {
                index: m.index as u8,
                subtract: false,
                shift,
                amount,
            }
        } else {
            transfer::Offset::Immediate(i32::try_from(m.displacement).map_err(|_| Error::Range)?)
        };
        let top = transfer::Op::Unprivileged {
            op,
            reg: rt,
            base: m.base as u8,
            offset,
        };
        let i = if thumb {
            top.assemble_thumb(p, ip, State::default())?.0
        } else {
            top.assemble(p, ip, parsed.cond)?
        };
        check_encoded(i, ip)
    })())
}

fn list_writeback(addr: transfer::Address, addressing: Addressing) -> Result<bool> {
    use transfer::Address::*;
    match (addressing, addr) {
        (Addressing::Plain, _) => Ok(false),
        (Addressing::PostIndex, IncrementAfter | DecrementAfter)
        | (Addressing::PreIndex, IncrementBefore | DecrementBefore) => Ok(true),
        _ => Err(Error::Operand),
    }
}

fn select_block_or_state(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
    addressing: Addressing,
) -> Option<Result<Instruction<'static>>> {
    use transfer::{Address::*, ListOp};
    let thumb = p.mode == 16;
    let width = match parsed.width {
        Width::Auto => transfer::Width::Auto,
        Width::Narrow => transfer::Width::Narrow,
        Width::Wide => transfer::Width::Wide,
    };

    if matches!(parsed.base, "push" | "pop") {
        if addressing != Addressing::Plain {
            return Some(Err(Error::Operand));
        }
        let [Imm(mask)] = *args else {
            return Some(Err(Error::Operand));
        };
        let Ok(registers) = u16::try_from(mask) else {
            return Some(Err(Error::Range));
        };
        let load = parsed.base == "pop";
        let op = transfer::Op::List {
            op: if load { ListOp::Load } else { ListOp::Store },
            address: if load {
                IncrementAfter
            } else {
                DecrementBefore
            },
            base: 13,
            registers,
            writeback: true,
            width,
        };
        return Some(
            match if thumb {
                op.assemble_thumb(p, ip, State::default()).map(|(i, _)| i)
            } else {
                op.assemble(p, ip, parsed.cond)
            } {
                Ok(i) => check_encoded(i, ip),
                Err(e)
                    if thumb
                        && parsed.width != Width::Narrow
                        && registers.count_ones() == 1
                        && (allow_fallback(e) || e == Error::Invalid) =>
                {
                    let rt = registers.trailing_zeros() as u8;
                    let address = if load {
                        thumb_mem::Address::Post {
                            base: 13,
                            displacement: 4,
                        }
                    } else {
                        thumb_mem::Address::Pre {
                            base: 13,
                            displacement: -4,
                        }
                    };
                    thumb_mem::Op {
                        kind: if load {
                            thumb_mem::Kind::Ldr
                        } else {
                            thumb_mem::Kind::Str
                        },
                        rt,
                        rt2: None,
                        address,
                    }
                    .assemble(p, ip, State::default())
                    .and_then(|i| check_encoded(i, ip))
                }
                Err(e) => Err(e),
            },
        );
    }

    if let Some((list_op, addr)) = match parsed.base {
        "ldm" | "ldmia" | "ldmfd" => Some((ListOp::Load, IncrementAfter)),
        "ldmdb" | "ldmea" => Some((ListOp::Load, DecrementBefore)),
        "ldmda" | "ldmfa" => Some((ListOp::Load, DecrementAfter)),
        "ldmib" | "ldmed" => Some((ListOp::Load, IncrementBefore)),
        "stm" | "stmia" | "stmea" => Some((ListOp::Store, IncrementAfter)),
        "stmdb" | "stmfd" => Some((ListOp::Store, DecrementBefore)),
        "stmda" | "stmed" => Some((ListOp::Store, DecrementAfter)),
        "stmib" | "stmfa" => Some((ListOp::Store, IncrementBefore)),
        _ => None,
    } {
        return Some((|| {
            let [Reg(base), Imm(mask)] = *args else {
                return Err(Error::Operand);
            };
            let writeback = list_writeback(addr, addressing)?;
            let registers = u16::try_from(mask).map_err(|_| Error::Range)?;
            let op = transfer::Op::List {
                op: list_op,
                address: addr,
                base: reg_u8(Reg(base))?,
                registers,
                writeback,
                width,
            };
            let i = if thumb {
                op.assemble_thumb(p, ip, State::default())?.0
            } else {
                op.assemble(p, ip, parsed.cond)?
            };
            check_encoded(i, ip)
        })());
    }

    if let Some(addr) = match parsed.base {
        "rfe" | "rfeia" => Some(IncrementAfter),
        "rfedb" => Some(DecrementBefore),
        "rfeda" => Some(DecrementAfter),
        "rfeib" => Some(IncrementBefore),
        _ => None,
    } {
        if parsed.cond != Condition32::Al || (thumb && parsed.width == Width::Narrow) {
            return Some(Err(Error::Operand));
        }
        return Some((|| {
            let [Reg(base)] = *args else {
                return Err(Error::Operand);
            };
            let writeback = list_writeback(addr, addressing)?;
            let op = transfer::Op::Rfe {
                address: addr,
                base: reg_u8(Reg(base))?,
                writeback,
            };
            let i = if thumb {
                op.assemble_thumb(p, ip, State::default())?.0
            } else {
                op.assemble(p, ip, Condition32::Al)?
            };
            check_encoded(i, ip)
        })());
    }

    if let Some(addr) = match parsed.base {
        "srs" | "srsia" => Some(IncrementAfter),
        "srsdb" => Some(DecrementBefore),
        "srsda" => Some(DecrementAfter),
        "srsib" => Some(IncrementBefore),
        _ => None,
    } {
        if parsed.cond != Condition32::Al || (thumb && parsed.width == Width::Narrow) {
            return Some(Err(Error::Operand));
        }
        return Some((|| {
            let mode = match *args {
                [Reg(13), Imm(m)] => u8::try_from(m).map_err(|_| Error::Range)?,
                _ => return Err(Error::Operand),
            };
            let writeback = list_writeback(addr, addressing)?;
            let op = transfer::Op::Srs {
                address: addr,
                mode,
                writeback,
            };
            let i = if thumb {
                op.assemble_thumb(p, ip, State::default())?.0
            } else {
                op.assemble(p, ip, Condition32::Al)?
            };
            check_encoded(i, ip)
        })());
    }

    None
}

// ---------------------------------------------------------------------------
// Prefetch hints (PLD, PLDW, PLI)
// ---------------------------------------------------------------------------

fn select_prefetch(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    let hint = match parsed.base {
        "pld" => prefetch::Hint::Pld,
        "pldw" => prefetch::Hint::Pldw,
        "pli" => prefetch::Hint::Pli,
        _ => return None,
    };
    if parsed.cond != Condition32::Al || (p.mode == 16 && parsed.width == Width::Narrow) {
        return Some(Err(Error::Operand));
    }
    Some((|| {
        let (addr_op, shift_pair) = match *args {
            [addr_op] => (addr_op, None),
            [addr_op, Imm(k), Imm(amt)] => (addr_op, Some((k, amt))),
            _ => return Err(Error::Operand),
        };
        let address = if let Some(target_res) = extract_literal(addr_op, 0, true) {
            if shift_pair.is_some() {
                return Err(Error::Operand);
            }
            prefetch::Address::Literal {
                target: target_res?,
            }
        } else {
            let Mem(m) = addr_op else {
                return Err(Error::Operand);
            };
            if m.width != 0 || m.base >= 16 {
                return Err(Error::Operand);
            }
            if m.scale != 0 || m.index != 0 || shift_pair.is_some() {
                if m.displacement != 0 || m.index >= 16 || (m.scale != 0 && m.scale != 1) {
                    return Err(Error::Operand);
                }
                let (shift, amount) = match shift_pair {
                    None => (Shift32::Lsl, 0),
                    Some((k, amt)) => (shift32(k)?, u8::try_from(amt).map_err(|_| Error::Range)?),
                };
                prefetch::Address::Register {
                    base: m.base as u8,
                    index: m.index as u8,
                    subtract: false,
                    shift,
                    amount,
                }
            } else {
                prefetch::Address::Immediate {
                    base: m.base as u8,
                    displacement: i16::try_from(m.displacement).map_err(|_| Error::Range)?,
                }
            }
        };
        prefetch::Op { hint, address }
            .assemble(p, ip)
            .and_then(|i| check_encoded(i, ip))
    })())
}

// ---------------------------------------------------------------------------
// Atomics & exclusives
// ---------------------------------------------------------------------------

fn select_atomic(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    use atomic::{Operation::*, Order::*, Size::*};
    let (operation, order, size) = match parsed.base {
        "lda" => (Load, Acquire, Word),
        "ldab" => (Load, Acquire, Byte),
        "ldah" => (Load, Acquire, Half),
        "stl" => (Store, Release, Word),
        "stlb" => (Store, Release, Byte),
        "stlh" => (Store, Release, Half),
        "ldrex" => (LoadExclusive, Relaxed, Word),
        "ldrexb" => (LoadExclusive, Relaxed, Byte),
        "ldrexh" => (LoadExclusive, Relaxed, Half),
        "ldrexd" => (LoadExclusive, Relaxed, PairWord),
        "strex" => (StoreExclusive, Relaxed, Word),
        "strexb" => (StoreExclusive, Relaxed, Byte),
        "strexh" => (StoreExclusive, Relaxed, Half),
        "strexd" => (StoreExclusive, Relaxed, PairWord),
        "ldaex" => (LoadExclusive, Acquire, Word),
        "ldaexb" => (LoadExclusive, Acquire, Byte),
        "ldaexh" => (LoadExclusive, Acquire, Half),
        "ldaexd" => (LoadExclusive, Acquire, PairWord),
        "stlex" => (StoreExclusive, Release, Word),
        "stlexb" => (StoreExclusive, Release, Byte),
        "stlexh" => (StoreExclusive, Release, Half),
        "stlexd" => (StoreExclusive, Release, PairWord),
        _ => return None,
    };
    if p.mode == 16 && parsed.width == Width::Narrow {
        return Some(Err(Error::Operand));
    }
    let form = atomic::Form {
        operation,
        order,
        size,
    };
    Some((|| {
        let code = form.code_for(p)?;
        let expected_len =
            usize::from(operation == StoreExclusive) + usize::from(size == PairWord) + 2;
        if args.len() != expected_len {
            return Err(Error::Operand);
        }
        if let Some(Mem(m)) = args.last() {
            if m.width != u16::from(form.element_bits()) * u16::from(form.elements())
                || m.scale != 0
                || m.index != 0
                || m.target.is_some()
            {
                return Err(Error::Operand);
            }
        } else {
            return Err(Error::Operand);
        }
        let mut req = Instruction::new(p, ip, &[], code, "");
        req.operands[..args.len()].copy_from_slice(args);
        if parsed.cond != Condition32::Al {
            crate::pred(&mut req, parsed.cond as u32);
        }
        let word = atomic::aarch32::encode(&req)?;
        let mut i = Instruction::new(p, ip, &[], 0, "");
        i.advance = 4;
        if p.mode == 16 {
            arm32::thumb(&mut i, word, State::default())?;
        } else {
            arm32::arm(&mut i, word)?;
        }
        if i.code != code || i.operands != req.operands {
            return Err(Error::Operand);
        }
        check_encoded(i, ip)
    })())
}

// ---------------------------------------------------------------------------
// Status registers (MRS, MSR)
// ---------------------------------------------------------------------------

fn select_status(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    if !matches!(parsed.base, "mrs" | "msr") {
        return None;
    }
    if p.mode == 16 && parsed.width == Width::Narrow {
        return Some(Err(Error::Operand));
    }
    Some((|| {
        let (action, spec_id) = match (parsed.base, args) {
            ("mrs", [Reg(_), Reg(spec)]) => (status::Action::Read, *spec),
            ("msr", [Reg(spec), Reg(_)]) => (status::Action::Write, *spec),
            ("msr", [Reg(spec), Imm(_)]) => (status::Action::Immediate, *spec),
            _ => return Err(Error::Operand),
        };
        let op = status::forms(p)
            .find(|op| op.action() == action && op.id() == spec_id)
            .ok_or(Error::Operand)?;
        status::assemble(p, ip, parsed.cond, State::default(), op, args)
            .and_then(|i| check_encoded(i, ip))
    })())
}

// ---------------------------------------------------------------------------
// Crypto & CRC32
// ---------------------------------------------------------------------------

fn select_crypto(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    use crypto::*;
    let op = match parsed.base {
        "aese.8" => AESE,
        "aesd.8" => AESD,
        "aesmc.8" => AESMC,
        "aesimc.8" => AESIMC,
        "sha1h.32" => SHA1H,
        "sha1su1.32" => SHA1SU1,
        "sha256su0.32" => SHA256SU0,
        "vmull.p64" => PMULL64,
        "sha1c.32" => SHA1C,
        "sha1p.32" => SHA1P,
        "sha1m.32" => SHA1M,
        "sha1su0.32" => SHA1SU0,
        "sha256h.32" => SHA256H,
        "sha256h2.32" => SHA256H2,
        "sha256su1.32" => SHA256SU1,
        "crc32b" => CRC32B,
        "crc32h" => CRC32H,
        "crc32w" => CRC32W,
        "crc32cb" => CRC32CB,
        "crc32ch" => CRC32CH,
        "crc32cw" => CRC32CW,
        _ => return None,
    };
    if parsed.cond != Condition32::Al || (p.mode == 16 && parsed.width == Width::Narrow) {
        return Some(Err(Error::Operand));
    }
    Some(crypto::assemble(p, ip, op, args).and_then(|i| check_encoded(i, ip)))
}

// ---------------------------------------------------------------------------
// Armv8.1-M Low Overhead Branch & Branch Future
// ---------------------------------------------------------------------------

fn select_loops(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
) -> Option<Result<Instruction<'static>>> {
    let mut matched = false;
    let mut last_err = Error::Operand;
    for op in loops::forms() {
        if op.name() != parsed.base {
            continue;
        }
        matched = true;
        if parsed.width == Width::Narrow {
            return Some(Err(Error::Operand));
        }
        match op.assemble(p, ip, State::default(), args) {
            Ok((i, _)) => return Some(check_encoded(i, ip)),
            Err(e) => last_err = e,
        }
    }
    matched.then_some(Err(last_err))
}

// ---------------------------------------------------------------------------
// M-profile FP status and context transfers
// ---------------------------------------------------------------------------

fn select_mstate(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
    addressing: Addressing,
) -> Option<Result<Instruction<'static>>> {
    if p.mode != 16 || p.options & M_PROFILE == 0 {
        return None;
    }
    let op = match (parsed.base, args) {
        ("vmrs", [_, Index(sel)]) => {
            mstate::Register::from_selector(u8::try_from(*sel).ok()?)?.transfer(true)
        }
        ("vmsr", [Index(sel), _]) => {
            mstate::Register::from_selector(u8::try_from(*sel).ok()?)?.transfer(false)
        }
        ("vldr" | "vstr", [Index(sel), Mem(m)]) => {
            let reg = mstate::Register::from_selector(u8::try_from(*sel).ok()?)?;
            let mode = match addressing {
                Addressing::Plain => mstate::Address::Offset,
                Addressing::PreIndex => mstate::Address::Pre,
                Addressing::PostIndex => mstate::Address::Post,
                Addressing::Index(_, _) => return Some(Err(Error::Operand)),
            };
            reg.memory(parsed.base == "vldr", mode, m.displacement < 0)
        }
        ("vlldm" | "vlstm", [_, _, Imm(count)]) => {
            if addressing != Addressing::Plain || !matches!(count, 16 | 32) {
                return Some(Err(Error::Operand));
            }
            mstate::Op::lazy(parsed.base == "vlldm", *count == 32)
        }
        ("vscclrm", [Reg(r), _, _]) => {
            if addressing != Addressing::Plain {
                return Some(Err(Error::Operand));
            }
            if (256..=287).contains(r) {
                mstate::Op::CLEAR_S
            } else if (288..=319).contains(r) {
                mstate::Op::CLEAR_D
            } else {
                return Some(Err(Error::Operand));
            }
        }
        _ => return None,
    };
    if parsed.width == Width::Narrow {
        return Some(Err(Error::Operand));
    }
    Some(
        op.assemble(p, ip, State::default(), args)
            .and_then(|(i, _)| check_encoded(i, ip)),
    )
}

// ---------------------------------------------------------------------------
// VFP scalar floating point and transfers
// ---------------------------------------------------------------------------

fn vfp_precision(s: &str) -> Option<vfp::Precision> {
    match s {
        "f16" | "16" => Some(vfp::Precision::F16),
        "f32" => Some(vfp::Precision::F32),
        "f64" => Some(vfp::Precision::F64),
        _ => None,
    }
}

fn vfp_precision_from_reg(op: Operand<'_>) -> Option<vfp::Precision> {
    match op {
        Reg(256..=287) => Some(vfp::Precision::F32),
        Reg(288..=319) => Some(vfp::Precision::F64),
        _ => None,
    }
}

fn vfp_scalar_kind(head: &str) -> Option<vfp::Scalar> {
    use vfp::Scalar::*;
    Some(match head {
        "vmla" => Mla,
        "vmls" => Mls,
        "vnmls" => Nmls,
        "vnmla" => Nmla,
        "vmul" => Mul,
        "vnmul" => Nmul,
        "vadd" => Add,
        "vsub" => Sub,
        "vdiv" => Div,
        "vfnms" => Fnms,
        "vfnma" => Fnma,
        "vfma" => Fma,
        "vfms" => Fms,
        "vseleq" => SelectEq,
        "vselvs" => SelectVs,
        "vselge" => SelectGe,
        "vselgt" => SelectGt,
        "vmaxnm" => MaxNum,
        "vminnm" => MinNum,
        "vabs" => Absolute,
        "vneg" => Negate,
        "vsqrt" => Sqrt,
        "vrintr" => RoundCurrent,
        "vrintz" => RoundZero,
        "vrintx" => RoundExact,
        "vrinta" => RoundAway,
        "vrintn" => RoundEven,
        "vrintp" => RoundPlus,
        "vrintm" => RoundMinus,
        _ => return None,
    })
}

fn vfp_cvt_op(head: &str, s1: &str, s2: &str) -> Result<vfp::Op> {
    use vfp::{Precision::*, Scalar::*};
    if head == "vjcvt" && s1 == "s32" && s2 == "f64" {
        return Ok(vfp::Op::JAVASCRIPT);
    }
    if head == "vcvtb" || head == "vcvtt" {
        let top = head == "vcvtt";
        return match (s1, s2) {
            ("f16", "f32") => F32.scalar(if top { ToHalfTop } else { ToHalfBottom }),
            ("f16", "f64") => F64.scalar(if top { ToHalfTop } else { ToHalfBottom }),
            ("f32", "f16") => F32.scalar(if top { FromHalfTop } else { FromHalfBottom }),
            ("f64", "f16") => F64.scalar(if top { FromHalfTop } else { FromHalfBottom }),
            ("bf16", "f32") => Ok(if top {
                vfp::Op::BFLOAT_TOP
            } else {
                vfp::Op::BFLOAT_BOTTOM
            }),
            _ => Err(Error::Unsupported),
        };
    }
    if head == "vcvtr" {
        let src = vfp_precision(s2).ok_or(Error::Unsupported)?;
        return match s1 {
            "s32" => src.scalar(ToSignedCurrent),
            "u32" => src.scalar(ToUnsignedCurrent),
            _ => Err(Error::Unsupported),
        };
    }
    if matches!(head, "vcvta" | "vcvtn" | "vcvtp" | "vcvtm") {
        let src = vfp_precision(s2).ok_or(Error::Unsupported)?;
        let kind = match (head, s1) {
            ("vcvta", "u32") => ToUnsignedAway,
            ("vcvta", "s32") => ToSignedAway,
            ("vcvtn", "u32") => ToUnsignedEven,
            ("vcvtn", "s32") => ToSignedEven,
            ("vcvtp", "u32") => ToUnsignedPlus,
            ("vcvtp", "s32") => ToSignedPlus,
            ("vcvtm", "u32") => ToUnsignedMinus,
            ("vcvtm", "s32") => ToSignedMinus,
            _ => return Err(Error::Unsupported),
        };
        return src.scalar(kind);
    }
    if head == "vcvt" {
        return match (s1, s2) {
            ("f64", "f32") => F32.scalar(ChangePrecision),
            ("f32", "f64") => F64.scalar(ChangePrecision),
            ("s32", d) => vfp_precision(d)
                .ok_or(Error::Unsupported)?
                .scalar(ToSignedZero),
            ("u32", d) => vfp_precision(d)
                .ok_or(Error::Unsupported)?
                .scalar(ToUnsignedZero),
            (d, "s32") => vfp_precision(d)
                .ok_or(Error::Unsupported)?
                .scalar(FromSigned),
            (d, "u32") => vfp_precision(d)
                .ok_or(Error::Unsupported)?
                .scalar(FromUnsigned),
            _ => Err(Error::Unsupported),
        };
    }
    Err(Error::Unsupported)
}

fn select_vfp(
    p: Profile,
    ip: u64,
    parsed: Parsed<'_>,
    args: &[Operand<'_>],
    addressing: Addressing,
) -> Option<Result<Instruction<'static>>> {
    let mut parts = parsed.base.split('.');
    let head = parts.next()?;
    let s1 = parts.next();
    let s2 = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let thumb = p.mode == 16;
    if thumb && parsed.width == Width::Narrow {
        return match head {
            "vldr" | "vstr" | "vldmia" | "vldmdb" | "vstmia" | "vstmdb" | "vmrs" | "vmsr"
            | "vmov" | "vdup" | "vmovx" | "vins" | "vcmp" | "vcmpe" | "vcvt" | "vcvtr"
            | "vcvtb" | "vcvtt" | "vcvta" | "vcvtn" | "vcvtp" | "vcvtm" | "vjcvt" => {
                Some(Err(Error::Operand))
            }
            _ => vfp_scalar_kind(head).map(|_| Err(Error::Operand)),
        };
    }
    let run = |op: vfp::Op, ops: &[Operand<'_>]| {
        vfp::assemble(p, ip, parsed.cond, op, ops).and_then(|i| check_encoded(i, ip))
    };

    if matches!(head, "vldr" | "vstr") {
        if addressing != Addressing::Plain || s2.is_some() {
            return Some(Err(Error::Operand));
        }
        let load = head == "vldr";
        let Some(&[rt, addr_op]) = (args.len() == 2).then_some(args) else {
            return Some(Err(Error::Operand));
        };
        let prec = match s1 {
            Some(suf) => match vfp_precision(suf) {
                Some(pr) => pr,
                None => return Some(Err(Error::Unsupported)),
            },
            None => match vfp_precision_from_reg(rt) {
                Some(pr) => pr,
                None => return Some(Err(Error::Operand)),
            },
        };
        let mem = match addr_op {
            To(target) if load => Mem(Memory {
                base: 15,
                width: prec.bits(),
                target: Some(target),
                ..Memory::default()
            }),
            Mem(m) => Mem(m),
            _ => return Some(Err(Error::Operand)),
        };
        return Some(run(prec.transfer(load), &[rt, mem]));
    }

    if let Some((load, db)) = match head {
        "vldmia" => Some((true, false)),
        "vldmdb" => Some((true, true)),
        "vstmia" => Some((false, false)),
        "vstmdb" => Some((false, true)),
        _ => None,
    } {
        if s1.is_some() || args.len() != 3 {
            return Some(Err(Error::Operand));
        }
        let wb = match (db, addressing) {
            (false, Addressing::Plain) => false,
            (false, Addressing::PostIndex) => true,
            (true, Addressing::PreIndex) => true,
            _ => return Some(Err(Error::Operand)),
        };
        let Some(prec) = vfp_precision_from_reg(args[1]) else {
            return Some(Err(Error::Operand));
        };
        return Some(
            prec.multiple(load, db, wb, false)
                .and_then(|op| run(op, args)),
        );
    }

    if addressing != Addressing::Plain {
        return None;
    }

    if matches!(head, "vmrs" | "vmsr") {
        if s1.is_some() {
            return Some(Err(Error::Operand));
        }
        let to_core = head == "vmrs";
        let sel = match (to_core, args) {
            (true, [_, Index(s)]) | (false, [Index(s), _]) => *s,
            _ => return Some(Err(Error::Operand)),
        };
        return Some((|| {
            let sys = vfp::System::from_selector(u8::try_from(sel).map_err(|_| Error::Operand)?)
                .ok_or(Error::Operand)?;
            run(sys.op(to_core)?, args)
        })());
    }

    if head == "vmov" {
        return Some((|| match (s1, s2, args) {
            (None, None, [Reg(a @ 256..=287), Reg(b @ 0..=14)]) => {
                run(vfp::Precision::F32.core(false), &[Reg(*a), Reg(*b)])
            }
            (None, None, [Reg(a @ 0..=14), Reg(b @ 256..=287)]) => {
                run(vfp::Precision::F32.core(true), &[Reg(*a), Reg(*b)])
            }
            (Some("f16"), None, [Reg(a @ 256..=287), Reg(b @ 0..=14)]) => {
                run(vfp::Precision::F16.core(false), &[Reg(*a), Reg(*b)])
            }
            (Some("f16"), None, [Reg(a @ 0..=14), Reg(b @ 256..=287)]) => {
                run(vfp::Precision::F16.core(true), &[Reg(*a), Reg(*b)])
            }
            (None, None, [Reg(a @ 288..=319), Reg(b @ 0..=14), Reg(c @ 0..=14)]) => run(
                vfp::Precision::F64.core(false),
                &[Reg(*a), Reg(*b), Reg(*c)],
            ),
            (None, None, [Reg(a @ 0..=14), Reg(b @ 0..=14), Reg(c @ 288..=319)]) => {
                run(vfp::Precision::F64.core(true), &[Reg(*a), Reg(*b), Reg(*c)])
            }
            (
                None,
                None,
                [
                    Reg(s0 @ 256..=287),
                    Reg(s1 @ 256..=287),
                    Reg(r0 @ 0..=14),
                    Reg(r1 @ 0..=14),
                ],
            ) => run(
                vfp::Op::singles(false),
                &[Reg(*s0), Reg(*s1), Reg(*r0), Reg(*r1)],
            ),
            (
                None,
                None,
                [
                    Reg(r0 @ 0..=14),
                    Reg(r1 @ 0..=14),
                    Reg(s0 @ 256..=287),
                    Reg(s1 @ 256..=287),
                ],
            ) => run(
                vfp::Op::singles(true),
                &[Reg(*r0), Reg(*r1), Reg(*s0), Reg(*s1)],
            ),
            (Some(suf), None, [Reg(d), Reg(m)]) => {
                let prec = vfp_precision(suf).ok_or(Error::Unsupported)?;
                let _ = (d, m);
                run(prec.scalar(vfp::Scalar::Move)?, args)
            }
            (Some(suf), None, [Reg(_), Imm(_)]) => {
                let prec = vfp_precision(suf).ok_or(Error::Unsupported)?;
                run(prec.scalar(vfp::Scalar::Immediate)?, args)
            }
            (Some(suf), None, [a, b, Imm(_)]) => {
                let (bits, unsigned) = match suf {
                    "8" => (8, false),
                    "16" => (16, false),
                    "32" => (32, false),
                    "s8" => (8, false),
                    "u8" => (8, true),
                    "s16" => (16, false),
                    "u16" => (16, true),
                    _ => return Err(Error::Unsupported),
                };
                let to_core = matches!(a, Reg(0..=14)) && !matches!(b, Reg(0..=14));
                run(vfp::Op::lane(to_core, unsigned, bits)?, args)
            }
            _ => Err(Error::Operand),
        })());
    }

    if head == "vdup" {
        let (Some(suf), None, [Reg(dst), Reg(_)]) = (s1, s2, args) else {
            return Some(Err(Error::Operand));
        };
        let bits = match suf {
            "8" => 8,
            "16" => 16,
            "32" => 32,
            _ => return Some(Err(Error::Unsupported)),
        };
        let is_q = (160..=175).contains(dst);
        return Some(vfp::Op::duplicate(is_q, bits).and_then(|op| run(op, args)));
    }

    if head == "vmovx" && s1 == Some("f16") && s2.is_none() {
        return Some(run(vfp::Op::MOVE_HIGH, args));
    }
    if head == "vins" && s1 == Some("f16") && s2.is_none() {
        return Some(run(vfp::Op::INSERT_HIGH, args));
    }

    if matches!(head, "vcmp" | "vcmpe") {
        let (Some(suf), None) = (s1, s2) else {
            return Some(Err(Error::Operand));
        };
        let Some(prec) = vfp_precision(suf) else {
            return Some(Err(Error::Unsupported));
        };
        let exc = head == "vcmpe";
        let kind = match args {
            [_, Imm(0)] => {
                if exc {
                    vfp::Scalar::CompareZeroException
                } else {
                    vfp::Scalar::CompareZero
                }
            }
            [_, Reg(_)] => {
                if exc {
                    vfp::Scalar::CompareException
                } else {
                    vfp::Scalar::Compare
                }
            }
            _ => return Some(Err(Error::Operand)),
        };
        return Some(prec.scalar(kind).and_then(|op| run(op, args)));
    }

    if let (Some(a), Some(b)) = (s1, s2)
        && matches!(
            head,
            "vcvt" | "vcvtr" | "vcvtb" | "vcvtt" | "vcvta" | "vcvtn" | "vcvtp" | "vcvtm" | "vjcvt"
        )
    {
        if head == "vcvt" && args.len() == 3 {
            let fixed = match (a, b) {
                (d, "s32") => vfp_precision(d).map(|p| p.fixed(false, true, 32)),
                (d, "u32") => vfp_precision(d).map(|p| p.fixed(false, false, 32)),
                ("s32", d) => vfp_precision(d).map(|p| p.fixed(true, true, 32)),
                ("u32", d) => vfp_precision(d).map(|p| p.fixed(true, false, 32)),
                (d, "s16") => vfp_precision(d).map(|p| p.fixed(false, true, 16)),
                (d, "u16") => vfp_precision(d).map(|p| p.fixed(false, false, 16)),
                ("s16", d) => vfp_precision(d).map(|p| p.fixed(true, true, 16)),
                ("u16", d) => vfp_precision(d).map(|p| p.fixed(true, false, 16)),
                _ => None,
            };
            if let Some(op_res) = fixed {
                return Some(op_res.and_then(|op| run(op, args)));
            }
        }
        return Some(vfp_cvt_op(head, a, b).and_then(|op| run(op, args)));
    }

    if let Some(kind) = vfp_scalar_kind(head) {
        let (Some(suf), None) = (s1, s2) else {
            return Some(Err(Error::Operand));
        };
        let Some(prec) = vfp_precision(suf) else {
            return Some(Err(Error::Unsupported));
        };
        return Some(prec.scalar(kind).and_then(|op| run(op, args)));
    }

    None
}
