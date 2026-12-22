#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Structural WebAssembly operators and expression framing.
use varcha_core::*;
pub mod atomic;
mod branch;
mod operators;
#[cfg(feature = "asm")]
pub use branch::br_table;
pub use branch::branch_depths;
#[cfg(feature = "relocate")]
pub use branch::{label_depths, with_depths, with_labels};
#[cfg(feature = "asm")]
pub use operators::select;
pub use operators::{Argument, Operator, operator, operators};
pub mod exception;
pub mod gc;
pub mod module;
pub mod reference;
pub mod simd;
/// WebAssembly 1.0 MVP profile (mode `1`, no option bits).
pub const MVP: Profile = Profile::new(Target::Wasm, 1);
/// Default WebAssembly 2.0 profile (mode `2`, no option bits).
pub const DEFAULT: Profile = Profile::new(Target::Wasm, 2);
/// Enable 64-bit linear memory and table addresses in mode 2.
pub const MEMORY64: u64 = 1;
/// Enable multiple linear memories and explicit memory indices in mode 2.
pub const MULTI_MEMORY: u64 = 2;
/// Enable Core 3.0 relaxed vector instructions in mode 2.
pub const RELAXED_SIMD: u64 = 4;
/// Enable shared linear memories and the 0xfe atomic operators in mode 2.
pub const THREADS: u64 = 8;
/// Enable direct and indirect tail calls in mode 2.
pub const TAIL_CALL: u64 = 16;
/// Core 3.0 tag declarations, try_table, throw and throw_ref.
pub const EXCEPTIONS: u64 = 32;
/// Core 3.0 typed function references and null-refining branches.
pub const FUNCTION_REFERENCES: u64 = 64;
/// Core 3.0 integer constant arithmetic and earlier immutable global references.
pub const EXTENDED_CONST: u64 = 128;
/// Core 3.0 GC, explicit recursive groups and subtyping. Requires FUNCTION_REFERENCES.
pub const GC: u64 = 256;

/// WebAssembly option bits in [`varcha_core::Profile::options`].
///
/// Mirrors `varcha_x86::opt`, `varcha_arm::opt` and `varcha_cil::opt` so
/// callers can discover accepted option bits without mixing constants across
/// targets.
pub mod opt {
    pub use crate::{
        EXCEPTIONS, EXTENDED_CONST, FUNCTION_REFERENCES, GC, MEMORY64, MULTI_MEMORY, RELAXED_SIMD,
        TAIL_CALL, THREADS,
    };

    /// The `Profile::options` bits of [`crate::MVP`] and [`crate::DEFAULT`]: none.
    pub const DEFAULT: u64 = 0;

    /// Every accepted WebAssembly bit of `Profile::options`.
    pub const MASK: u64 = MEMORY64
        | MULTI_MEMORY
        | RELAXED_SIMD
        | THREADS
        | TAIL_CALL
        | EXCEPTIONS
        | FUNCTION_REFERENCES
        | EXTENDED_CONST
        | GC;
}

/// Validate a WebAssembly profile independently of any input bytes.
///
/// Returns [`Error::Unsupported`] for another target and [`Error::Profile`] for
/// an invalid mode, extension word or option combination.
pub fn check_profile(profile: Profile) -> Result<()> {
    check(profile)
}

pub(crate) fn profile_tag(p: Profile) -> u16 {
    u16::from(p.mode == 2) | ((p.options & opt::MASK) as u16) << 1
}

pub(crate) const fn profile_from_tag(tag: u16) -> Profile {
    let mode = if tag & 1 != 0 { 2 } else { 1 };
    let options = ((tag >> 1) & 0x01ff) as u64;
    Profile::new(Target::Wasm, mode).with_options(options)
}

type Ty = u64;
fn check(p: Profile) -> Result<()> {
    if p.target != Target::Wasm {
        return Err(Error::Unsupported);
    }
    if p.extensions != 0
        || p.extensions_1 != 0
        || p.extensions_2 != 0
        || !matches!(p.mode, 1 | 2)
        || p.options & !opt::MASK != 0
        || p.options & GC != 0 && p.options & FUNCTION_REFERENCES == 0
        || p.mode == 1 && p.options != 0
    {
        Err(Error::Profile)
    } else {
        Ok(())
    }
}
/// Return the canonical mnemonic for full instruction ID `c`, including any prefix.
pub fn name(c: u32) -> Option<&'static str> {
    let (base, names): (u32, &[&str]) = match c {
        0..=5 => (0, &["unreachable", "nop", "block", "loop", "if", "else"]),
        8 => return Some("throw"),
        10 => return Some("throw_ref"),
        0xd3 => return Some("ref.eq"),
        0x1f => return Some("try_table"),
        0xb..=0x13 => (
            11,
            &[
                "end",
                "br",
                "br_if",
                "br_table",
                "return",
                "call",
                "call_indirect",
                "return_call",
                "return_call_indirect",
            ],
        ),
        0x14..=0x15 => (0x14, &["call_ref", "return_call_ref"]),
        0x1a..=0x1c => (0x1a, &["drop", "select", "select"]),
        0x20..=0x26 => (
            0x20,
            &[
                "local.get",
                "local.set",
                "local.tee",
                "global.get",
                "global.set",
                "table.get",
                "table.set",
            ],
        ),
        0x28..=0x44 => (
            0x28,
            &[
                "i32.load",
                "i64.load",
                "f32.load",
                "f64.load",
                "i32.load8_s",
                "i32.load8_u",
                "i32.load16_s",
                "i32.load16_u",
                "i64.load8_s",
                "i64.load8_u",
                "i64.load16_s",
                "i64.load16_u",
                "i64.load32_s",
                "i64.load32_u",
                "i32.store",
                "i64.store",
                "f32.store",
                "f64.store",
                "i32.store8",
                "i32.store16",
                "i64.store8",
                "i64.store16",
                "i64.store32",
                "memory.size",
                "memory.grow",
                "i32.const",
                "i64.const",
                "f32.const",
                "f64.const",
            ],
        ),
        0x45..=0x66 => (
            0x45,
            &[
                "i32.eqz", "i32.eq", "i32.ne", "i32.lt_s", "i32.lt_u", "i32.gt_s", "i32.gt_u",
                "i32.le_s", "i32.le_u", "i32.ge_s", "i32.ge_u", "i64.eqz", "i64.eq", "i64.ne",
                "i64.lt_s", "i64.lt_u", "i64.gt_s", "i64.gt_u", "i64.le_s", "i64.le_u", "i64.ge_s",
                "i64.ge_u", "f32.eq", "f32.ne", "f32.lt", "f32.gt", "f32.le", "f32.ge", "f64.eq",
                "f64.ne", "f64.lt", "f64.gt", "f64.le", "f64.ge",
            ],
        ),
        0x67..=0x8a => (
            0x67,
            &[
                "i32.clz",
                "i32.ctz",
                "i32.popcnt",
                "i32.add",
                "i32.sub",
                "i32.mul",
                "i32.div_s",
                "i32.div_u",
                "i32.rem_s",
                "i32.rem_u",
                "i32.and",
                "i32.or",
                "i32.xor",
                "i32.shl",
                "i32.shr_s",
                "i32.shr_u",
                "i32.rotl",
                "i32.rotr",
                "i64.clz",
                "i64.ctz",
                "i64.popcnt",
                "i64.add",
                "i64.sub",
                "i64.mul",
                "i64.div_s",
                "i64.div_u",
                "i64.rem_s",
                "i64.rem_u",
                "i64.and",
                "i64.or",
                "i64.xor",
                "i64.shl",
                "i64.shr_s",
                "i64.shr_u",
                "i64.rotl",
                "i64.rotr",
            ],
        ),
        0x8b..=0xa6 => (
            0x8b,
            &[
                "f32.abs",
                "f32.neg",
                "f32.ceil",
                "f32.floor",
                "f32.trunc",
                "f32.nearest",
                "f32.sqrt",
                "f32.add",
                "f32.sub",
                "f32.mul",
                "f32.div",
                "f32.min",
                "f32.max",
                "f32.copysign",
                "f64.abs",
                "f64.neg",
                "f64.ceil",
                "f64.floor",
                "f64.trunc",
                "f64.nearest",
                "f64.sqrt",
                "f64.add",
                "f64.sub",
                "f64.mul",
                "f64.div",
                "f64.min",
                "f64.max",
                "f64.copysign",
            ],
        ),
        0xa7..=0xc4 => (
            0xa7,
            &[
                "i32.wrap_i64",
                "i32.trunc_f32_s",
                "i32.trunc_f32_u",
                "i32.trunc_f64_s",
                "i32.trunc_f64_u",
                "i64.extend_i32_s",
                "i64.extend_i32_u",
                "i64.trunc_f32_s",
                "i64.trunc_f32_u",
                "i64.trunc_f64_s",
                "i64.trunc_f64_u",
                "f32.convert_i32_s",
                "f32.convert_i32_u",
                "f32.convert_i64_s",
                "f32.convert_i64_u",
                "f32.demote_f64",
                "f64.convert_i32_s",
                "f64.convert_i32_u",
                "f64.convert_i64_s",
                "f64.convert_i64_u",
                "f64.promote_f32",
                "i32.reinterpret_f32",
                "i64.reinterpret_f64",
                "f32.reinterpret_i32",
                "f64.reinterpret_i64",
                "i32.extend8_s",
                "i32.extend16_s",
                "i64.extend8_s",
                "i64.extend16_s",
                "i64.extend32_s",
            ],
        ),
        0xd0..=0xd2 => (0xd0, &["ref.null", "ref.is_null", "ref.func"]),
        0xd4..=0xd6 => (0xd4, &["ref.as_non_null", "br_on_null", "br_on_non_null"]),
        0xfc00..=0xfc11 => (
            0xfc00,
            &[
                "i32.trunc_sat_f32_s",
                "i32.trunc_sat_f32_u",
                "i32.trunc_sat_f64_s",
                "i32.trunc_sat_f64_u",
                "i64.trunc_sat_f32_s",
                "i64.trunc_sat_f32_u",
                "i64.trunc_sat_f64_s",
                "i64.trunc_sat_f64_u",
                "memory.init",
                "data.drop",
                "memory.copy",
                "memory.fill",
                "table.init",
                "elem.drop",
                "table.copy",
                "table.grow",
                "table.size",
                "table.fill",
            ],
        ),
        0xfb00..=0xfbff => return gc::lookup(c).map(|op| op.name),
        0xfe00..=0xfeff => return atomic::lookup(c).map(|op| op.name),
        _ => return simd::lookup(c).map(|op| op.name),
    };
    names.get((c - base) as usize).copied()
}
#[derive(Clone)]
struct Read<'a> {
    b: &'a [u8],
    pos: usize,
    last: bool,
}
impl<'a> Read<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Overflow)?;
        require(self.b, end, self.last)?;
        let v = &self.b[self.pos..end];
        self.pos = end;
        Ok(v)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn leb(&mut self, bits: u32, signed: bool) -> Result<u64> {
        let mut value = 0u64;
        for shift in (0..bits).step_by(7) {
            let byte = self.byte()?;
            let keep = (bits - shift).min(7);
            let mask = ((1u16 << keep) - 1) as u8;
            let negative = signed && byte & (1 << (keep - 1)) != 0;
            let excess = if negative { 0x7f ^ mask } else { 0 };
            if byte & 0x7f & !mask != excess {
                return Err(Error::Invalid);
            }
            value |= u64::from(byte & mask) << shift;
            if byte < 128 {
                if negative && shift + keep < 64 {
                    value |= u64::MAX << (shift + keep)
                }
                return Ok(value);
            }
        }
        Err(Error::Invalid)
    }
    fn index(&mut self) -> Result<u32> {
        Ok(self.leb(32, false)? as u32)
    }
    fn value(&mut self, p: Profile) -> Result<Ty> {
        let v = self.byte()?;
        if matches!(v, 0x63 | 0x64) && p.options & (EXCEPTIONS | FUNCTION_REFERENCES) != 0 {
            self.pos -= 1;
            return Ok(reference::RefType::read(self, p)?.tag());
        }
        if value_type(v, p) {
            Ok(v.into())
        } else {
            Err(Error::Invalid)
        }
    }
    fn reserved(&mut self, allow: bool) -> Result<u32> {
        if allow {
            return self.index();
        }
        if self.byte()? != 0 {
            return Err(Error::Invalid);
        }
        Ok(0)
    }
    fn memarg(&mut self, p: Profile, max_align: u8, ops: &mut [Operand<'a>]) -> Result<()> {
        let flags = self.index()?;
        if flags >= 128
            || flags >= 64 && p.options & MULTI_MEMORY == 0
            || flags & 63 > u32::from(max_align)
        {
            return Err(Error::Invalid);
        }
        ops[0] = Operand::Imm(u64::from(flags & 63));
        ops[1] = Operand::Index(if flags >= 64 { self.index()? } else { 0 });
        // Core 3.0 uses a u64 LEB for both memory types. A small memory32
        // offset may have more than five bytes of legal zero padding.
        let offset = self.leb(if p.mode == 1 { 32 } else { 64 }, false)?;
        if p.options & MEMORY64 == 0 && offset > u64::from(u32::MAX) {
            return Err(Error::Invalid);
        }
        ops[2] = Operand::Imm(offset);
        Ok(())
    }
}
fn value_type(v: u8, p: Profile) -> bool {
    matches!(v, 0x7c..=0x7f)
        || p.mode > 1 && matches!(v, 0x70 | 0x6f | 0x7b)
        || p.options & FUNCTION_REFERENCES != 0 && matches!(v, 0x72 | 0x73)
        || p.options & GC != 0 && matches!(v, 0x6a..=0x6e | 0x71)
        || p.options & EXCEPTIONS != 0 && matches!(v, exception::EXNREF | exception::NULLEXNREF)
}
fn block_type(v: i64, p: Profile) -> bool {
    if v >= 0 {
        return p.mode > 1 && v <= u32::MAX as i64;
    }
    v >= -64 && (v == -64 || value_type((v + 128) as u8, p))
}
fn supported(c: u32, p: Profile) -> bool {
    if p.mode == 1 {
        !matches!(c, 8 | 10 | 0x12..=0x15 | 0x1c | 0x1f | 0x25 | 0x26 | 0xc0..)
    } else {
        match c {
            8 | 10 | 0x1f => p.options & EXCEPTIONS != 0,
            0xd3 | 0xfb00..=0xfbff => p.options & GC != 0,
            0x12 | 0x13 => p.options & TAIL_CALL != 0,
            0x14 | 0xd4..=0xd6 => p.options & FUNCTION_REFERENCES != 0,
            0x15 => {
                p.options & (FUNCTION_REFERENCES | TAIL_CALL) == FUNCTION_REFERENCES | TAIL_CALL
            }
            0xfe00..=0xfeff => p.options & THREADS != 0,
            0xfd0100..=0xfd0113 => p.options & RELAXED_SIMD != 0,
            _ => true,
        }
    }
}
/// Target of a WebAssembly tail-call instruction.
#[cfg(feature = "asm")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TailCall {
    /// Direct tail call (`return_call`) naming a function index.
    Direct(u32),
    /// Indirect tail call (`return_call_indirect`) naming a signature type and table index.
    Indirect {
        /// Signature type index.
        ty: u32,
        /// Function table index.
        table: u32,
    },
}

/// Assemble a tail call. The enclosing module supplies the function result
/// type, indirect table address type and referenced signature for validation.
#[cfg(feature = "asm")]
pub fn tail_call(profile: Profile, target: TailCall) -> Result<Instruction<'static>> {
    check(profile)?;
    if profile.options & TAIL_CALL == 0 {
        return Err(Error::Profile);
    }
    match target {
        TailCall::Direct(f) => instruction(profile, 0x12, &[Operand::Index(f)]),
        TailCall::Indirect { ty, table } => {
            instruction(profile, 0x13, &[Operand::Index(ty), Operand::Index(table)])
        }
    }
}
/// Build an instruction record for profile `p`, full ID `c`, and explicit operands `ops`.
pub fn instruction<'a>(p: Profile, c: u32, ops: &[Operand<'a>]) -> Result<Instruction<'a>> {
    check(p)?;
    if let Some(op) = gc::lookup(c) {
        return op.build(p, c, ops);
    }
    if let Some(op) = simd::lookup(c) {
        return op.build(p, c, ops);
    }
    if let Some(op) = atomic::lookup(c) {
        return op.build(p, c, ops);
    }
    let mut i = Instruction::new(p, 0, &[], c, name(c).ok_or(Error::Unsupported)?);
    if ops.len() > 5 {
        return Err(Error::Operand);
    }
    i.operands[..ops.len()].copy_from_slice(ops);
    i.available = supported(c, p);
    if c == 0xd0 {
        match ops.first() {
            Some(Operand::Imm(0x6a..=0x6e | 0x71)) => i.available &= p.options & GC != 0,
            Some(Operand::Index(_) | Operand::Imm(0x72 | 0x73)) => {
                i.available &= p.options & FUNCTION_REFERENCES != 0
            }
            Some(Operand::Imm(0x69 | 0x74)) => i.available &= p.options & EXCEPTIONS != 0,
            _ => (),
        }
    }
    i.flow = match c {
        0 => Flow::Trap,
        8 | 10 => Flow::Indirect,
        0x04 | 0xd | 0xd5 | 0xd6 => Flow::Conditional,
        5 | 0xc | 0xe => Flow::Branch,
        0xf | 0x12 | 0x13 | 0x15 => Flow::Return,
        0x10 | 0x11 | 0x14 => Flow::Call,
        _ => Flow::Next,
    };
    #[cfg(feature = "info")]
    scalar_effects(&mut i);
    Ok(i)
}

#[cfg(feature = "info")]
fn scalar_effects(i: &mut Instruction<'_>) {
    let c = i.code;
    i.effects.reads = (1 << i.operands().len()) - 1;
    if matches!(c, 0xd5 | 0xd6) {
        i.effects.pop = Some(1);
    }
    if c == 8 {
        i.effects.push = Some(0);
    }
    let pair = match c {
        0 | 1 => Some((0, 0)),
        10 => Some((1, 0)),
        0xd3 => Some((2, 1)),
        0xd4 => Some((1, 1)),
        2..=4 | 0x1f
            if matches!(
                i.operands().first(),
                Some(Operand::Signed(-64..=-1) | Operand::Bytes(_))
            ) =>
        {
            Some((u16::from(c == 4), 0))
        }
        0x1a | 0x21 | 0x24 => Some((1, 0)),
        0x1b | 0x1c => Some((3, 1)),
        0x20 | 0x23 | 0x3f | 0x41..=0x44 | 0xd0 | 0xd2 | 0xfc10 => Some((0, 1)),
        0x22
        | 0x25
        | 0x28..=0x35
        | 0x40
        | 0x45
        | 0x50
        | 0x67..=0x69
        | 0x79..=0x7b
        | 0x8b..=0x91
        | 0x99..=0x9f
        | 0xa7..=0xc4
        | 0xd1
        | 0xfc00..=0xfc07 => Some((1, 1)),
        0x26 | 0x36..=0x3e => Some((2, 0)),
        0x46..=0x4f
        | 0x51..=0x66
        | 0x6a..=0x78
        | 0x7c..=0x8a
        | 0x92..=0x98
        | 0xa0..=0xa6
        | 0xfc0f => Some((2, 1)),
        0xfc08 | 0xfc0a..=0xfc0c | 0xfc0e | 0xfc11 => Some((3, 0)),
        0xfc09 | 0xfc0d => Some((0, 0)),
        _ => None,
    };
    if let Some((pop, push)) = pair {
        i.effects.pop = Some(pop);
        i.effects.push = Some(push)
    }
}
/// Decode one WebAssembly instruction from `b` at byte offset `ip`.
///
/// When `f` is `false`, incomplete inputs return [`Error::NeedMore`]; when `true`,
/// they return [`Error::Truncated`]. Recognized operators outside `p` decode with
/// `available == false`.
pub fn decode(
    p: Profile,
    b: &[u8],
    ip: u64,
    s: State,
    f: bool,
) -> Result<(Instruction<'_>, State)> {
    check(p)?;
    let mut r = Read { b, pos: 0, last: f };
    let op = r.byte()?;
    let c = match op {
        0xfc => {
            let sub = r.index()?;
            if sub > 17 {
                return Err(Error::Unsupported);
            }
            0xfc00 + sub
        }
        0xfb | 0xfd | 0xfe => {
            let sub = r.index()?;
            let mut i = if op == 0xfb {
                gc::operator(sub)
                    .ok_or(Error::Unsupported)?
                    .read(p, sub, &mut r)?
            } else if op == 0xfe {
                let op = atomic::operator(sub).ok_or(Error::Unsupported)?;
                op.read(p, 0xfe00 | sub, &mut r)?
            } else {
                let id = simd::code(sub).ok_or(Error::Unsupported)?;
                let op = simd::operator(sub).ok_or(Error::Unsupported)?;
                op.read(p, id, &mut r)?
            };
            i.ip = ip;
            i.advance = r.pos as u64;
            i.bytes = &b[..r.pos];
            return Ok((i, s));
        }
        _ => op as u32,
    };
    let mut i = instruction(p, c, &[])?;
    let a = &mut i.operands;
    let multi = p.options & MULTI_MEMORY != 0;
    match c {
        2..=4 | 0x1f => {
            let profile = if c == 0x1f {
                DEFAULT.with_options(EXCEPTIONS | (p.options & (FUNCTION_REFERENCES | GC)))
            } else {
                p
            };
            if matches!(b.get(r.pos), Some(0x63 | 0x64))
                && profile.options & (EXCEPTIONS | FUNCTION_REFERENCES) != 0
            {
                let start = r.pos;
                reference::RefType::read(&mut r, profile)?;
                a[0] = Operand::Bytes(&b[start..r.pos]);
            } else {
                let t = r.leb(33, true)? as i64;
                // Only non-negative type indices use s33.
                if !block_type(t, profile) || t < 0 && r.pos != 2 {
                    return Err(Error::Invalid);
                }
                a[0] = Operand::Signed(t)
            }
            if c == 0x1f {
                let count = r.index()?;
                let start = r.pos;
                for _ in 0..count {
                    exception::Catch::read(&mut r)?;
                }
                a[1] = Operand::Bytes(&b[start..r.pos]);
            }
        }
        0xc | 0xd | 0xd5 | 0xd6 => a[0] = Operand::Depth(r.index()?),
        0xe => {
            let count = r.index()?;
            let start = r.pos;
            for _ in 0..count {
                r.index()?;
            }
            a[0] = Operand::Bytes(&b[start..r.pos]);
            a[1] = Operand::Depth(r.index()?)
        }
        8 | 0x10 | 0x12 | 0x14 | 0x15 | 0x20..=0x26 | 0xd2 | 0xfc09 | 0xfc0d | 0xfc0f..=0xfc11 => {
            a[0] = Operand::Index(r.index()?)
        }
        0x11 | 0x13 => {
            a[0] = Operand::Index(r.index()?);
            a[1] = Operand::Index(r.reserved(c == 0x13 || p.mode > 1)?)
        }
        0x1c => {
            let n = r.index()? as usize;
            let start = r.pos;
            for _ in 0..n {
                r.value(p)?;
            }
            a[0] = Operand::Bytes(&b[start..r.pos])
        }
        0x28..=0x3e => r.memarg(p, 63, a)?,
        0x3f | 0x40 | 0xfc0b => a[0] = Operand::Index(r.reserved(multi)?),
        0x41 | 0x42 => a[0] = Operand::Signed(r.leb(if c == 0x41 { 32 } else { 64 }, true)? as i64),
        0x43 | 0x44 => {
            let mut bits = [0; 8];
            let n = if c == 0x43 { 4 } else { 8 };
            bits[..n].copy_from_slice(r.take(n)?);
            a[0] = Operand::Imm(u64::from_le_bytes(bits))
        }
        0xd0 => {
            let heap = reference::HeapType::read(&mut r)?;
            i.available &= heap.enabled(p);
            a[0] = heap.operand();
        }
        0xfc08 | 0xfc0a | 0xfc0c | 0xfc0e => {
            a[0] = Operand::Index(r.reserved(c != 0xfc0a || multi)?);
            a[1] = Operand::Index(r.reserved(c >= 0xfc0c || multi)?)
        }
        _ => (),
    }
    i.ip = ip;
    i.advance = r.pos as u64;
    i.bytes = &b[..r.pos];
    #[cfg(feature = "info")]
    scalar_effects(&mut i);
    Ok((i, s))
}
/// Iterate over the non-default depths in a br_table. The default is operand 1.
pub fn depths(b: &[u8]) -> impl Iterator<Item = Result<u32>> + '_ {
    let mut r = Read {
        b,
        pos: 0,
        last: true,
    };
    core::iter::from_fn(move || {
        if r.pos < b.len() {
            Some(r.index())
        } else {
            None
        }
    })
}
/// Control-frame kind tracked by [`Expression`].
#[derive(Default, Copy, Clone, PartialEq, Eq, Debug)]
pub enum Frame {
    /// A `block` frame.
    #[default]
    Block,
    /// A `loop` frame.
    Loop,
    /// The then-arm of an `if` frame.
    If,
    /// The else-arm of an `if` frame.
    Else,
    /// A `try_table` frame.
    TryTable,
}
/// Streaming structural framing checker for a WebAssembly expression.
pub struct Expression<'a> {
    stack: &'a mut [Frame],
    len: usize,
    closed: bool,
}
impl<'a> Expression<'a> {
    /// Create a framing checker backed by caller-supplied `stack`.
    pub fn new(stack: &'a mut [Frame]) -> Self {
        Self {
            stack,
            len: 0,
            closed: false,
        }
    }
    /// Return the current nested block depth (excluding the implicit function frame).
    pub fn depth(&self) -> usize {
        self.len
    }
    /// Confirm that the terminal `end` opcode closing the expression has been seen.
    pub fn finish(&self) -> Result<()> {
        if self.closed {
            Ok(())
        } else {
            Err(Error::Truncated)
        }
    }
    /// Move framing state into a larger caller-supplied `new` stack buffer.
    pub fn grow<'b>(self, new: &'b mut [Frame]) -> core::result::Result<Expression<'b>, Self> {
        if new.len() < self.len {
            return Err(self);
        }
        new[..self.len].copy_from_slice(&self.stack[..self.len]);
        Ok(Expression {
            stack: new,
            len: self.len,
            closed: self.closed,
        })
    }
    /// Decode one instruction and update the framing stack and branch-depth bounds.
    pub fn step<'b>(
        &mut self,
        p: Profile,
        b: &'b [u8],
        ip: u64,
        last: bool,
    ) -> Result<Instruction<'b>> {
        if self.closed {
            return Err(Error::Context);
        }
        let (i, _) = decode(p, b, ip, State::default(), last)?;
        match i.code {
            2..=4 | 0x1f => {
                if i.code == 0x1f {
                    for clause in exception::catches(&i)? {
                        if clause.depth() as usize > self.len {
                            return Err(Error::Range);
                        }
                    }
                }
                let slot = self
                    .stack
                    .get_mut(self.len)
                    .ok_or(Error::Scratch(self.len + 1))?;
                *slot = match i.code {
                    2 => Frame::Block,
                    3 => Frame::Loop,
                    0x1f => Frame::TryTable,
                    _ => Frame::If,
                };
                self.len += 1
            }
            5 => {
                if self.len == 0 || self.stack[self.len - 1] != Frame::If {
                    return Err(Error::Context);
                }
                self.stack[self.len - 1] = Frame::Else
            }
            11 => {
                if self.len > 0 {
                    self.len -= 1
                } else {
                    self.closed = true
                }
            }
            12..=14 | 0xd5 | 0xd6 | 0xfb18 | 0xfb19 => {
                for op in i.operands() {
                    match op {
                        Operand::Depth(d) if *d as usize > self.len => return Err(Error::Range),
                        Operand::Bytes(b) => {
                            for d in depths(b) {
                                if d? as usize > self.len {
                                    return Err(Error::Range);
                                }
                            }
                        }
                        _ => (),
                    }
                }
            }
            _ => (),
        }
        Ok(i)
    }
}
#[cfg(feature = "encode")]
mod encode;
#[cfg(feature = "encode")]
pub use encode::encode;

/// Validate the effective fields and refresh derived metadata. Retain the
/// original span (if any) separately from the canonical encoded length.
#[cfg(feature = "encode")]
pub fn checked<'a>(i: &Instruction<'a>) -> Result<Instruction<'a>> {
    if !i.available {
        return Err(Error::Profile);
    }
    let size = match encode(i, i.ip, &mut []) {
        Err(Error::Capacity(n)) => n,
        Err(e) => return Err(e),
        Ok(_) => return Err(Error::Invalid),
    };
    let mut rebuilt = instruction(i.profile, i.code, i.operands())?;
    rebuilt.advance = size as u64;
    rebuilt.ip = i.ip;
    rebuilt.bytes = i.bytes;
    Ok(rebuilt)
}

/// Validate `i` against its effective profile, opcode and operands, refresh
/// derived fields, and detach `bytes`.
///
/// Returns [`Error::Profile`] when `i.available` is `false` or the profile is
/// incompatible, and [`Error::Unsupported`] for another target.
#[cfg(feature = "encode")]
pub fn exact<'a>(i: &Instruction<'a>) -> Result<Instruction<'a>> {
    let mut rebuilt = checked(i)?;
    rebuilt.bytes = &[];
    Ok(rebuilt)
}

/// Build one instruction from a complete encoded template. Operand payloads
/// can borrow the template. The new record has no original location or span,
/// even if the template uses padded LEBs. Use decode for original bytes.
#[cfg(feature = "asm")]
pub fn from_encoding(p: Profile, wire: &[u8]) -> Result<Instruction<'_>> {
    let (mut i, _) = decode(p, wire, 0, State::default(), true)?;
    if i.bytes.len() != wire.len() {
        return Err(Error::Invalid);
    }
    i.bytes = &[];
    checked(&i)
}
/// Format `i` as plain text according to `syntax`.
#[cfg(feature = "format")]
pub fn format(
    i: &Instruction<'_>,
    syntax: Syntax,
    out: &mut dyn core::fmt::Write,
) -> core::fmt::Result {
    render(i, &mut varcha_core::printing::Printer::plain(out, syntax))
}

#[cfg(feature = "format")]
fn format_memarg(
    out: &mut varcha_core::printing::Printer<'_, '_>,
    align: u8,
    memory: u32,
    offset: u64,
) -> core::fmt::Result {
    use core::fmt::Write;
    use varcha_core::printing::Role;
    if memory != 0 {
        out.operand(1);
        out.write_char(' ')?;
        out.tag(Role::Index, memory)?;
    }
    out.operand(2);
    out.write_str(" offset=")?;
    out.numeric(Role::Displacement, offset, false)?;
    out.operand(0);
    out.write_str(" align=")?;
    out.unsigned(1u64 << align)
}

/// Render `i` into a structured [`varcha_core::printing::Printer`].
#[cfg(feature = "format")]
pub fn render(
    i: &Instruction<'_>,
    out: &mut varcha_core::printing::Printer<'_, '_>,
) -> core::fmt::Result {
    use core::fmt::Write;
    out.begin(i.profile.target);
    use varcha_core::printing::Role;
    if let Some(op) = simd::lookup(i.code) {
        return simd::format(i, op, out);
    }
    if let Some(op) = atomic::lookup(i.code) {
        return atomic::format(i, op, out);
    }
    if let Some(op) = gc::lookup(i.code) {
        return gc::format(i, op, out);
    }
    out.tag(Role::Mnemonic, i.mnemonic)?;
    for (n, a) in i.operands().iter().enumerate() {
        out.clear_operand();
        if i.code == 0x1f && n == 1 {
            out.operand(n);
            exception::format_catches(i, out)?;
            continue;
        }
        out.write_char(' ')?;
        out.operand(n);
        match a {
            Operand::Imm(v @ (0x6a..=0x73))
                if i.code == 0xd0 && i.profile.options & FUNCTION_REFERENCES != 0 =>
            {
                out.tag(
                    Role::Index,
                    reference::HeapType::abstract_type(*v as u8).map_err(|_| core::fmt::Error)?,
                )?
            }
            Operand::Signed(v @ -64..=-1)
                if matches!(i.code, 2..=4 | 0x1f)
                    && i.profile.options & FUNCTION_REFERENCES != 0
                    && matches!(128 + v, 0x69..=0x74) =>
            {
                let heap = reference::HeapType::abstract_type((128 + v) as u8)
                    .map_err(|_| core::fmt::Error)?;
                out.tag(
                    Role::Index,
                    reference::RefType {
                        nullable: true,
                        heap,
                    },
                )?
            }
            Operand::Bytes(bytes)
                if matches!(i.code, 2..=4 | 0x1c | 0x1f)
                    && i.profile.options & FUNCTION_REFERENCES != 0
                    && matches!(bytes.first(), Some(0x63 | 0x64 | 0x69..=0x74)) =>
            {
                let p = if i.code == 0x1f {
                    DEFAULT
                        .with_options(FUNCTION_REFERENCES | EXCEPTIONS | (i.profile.options & GC))
                } else {
                    i.profile
                };
                if let Ok(ty) = reference::RefType::parse(p, bytes) {
                    out.tag(Role::Bytes, ty)?
                } else {
                    // Structurally decoded select vectors can have invalid arity.
                    out.tag(Role::Bytes, format_args!("{bytes:x?}"))?
                }
            }
            Operand::Imm(v @ (0x69 | 0x74)) if i.code == 0xd0 => {
                out.tag(Role::Index, if *v == 0x69 { "exn" } else { "noexn" })?
            }
            Operand::Bytes([kind @ (0x63 | 0x64), ty @ (0x69 | 0x74)])
                if matches!(i.code, 2..=4 | 0x1f | 0x1c) =>
            {
                out.tag(
                    Role::Bytes,
                    format_args!(
                        "(ref {}{})",
                        if *kind == 0x63 { "null " } else { "" },
                        if *ty == 0x69 { "exn" } else { "noexn" }
                    ),
                )?
            }
            Operand::Signed(v) => out.integer(*v)?,
            Operand::Imm(v) if matches!(i.code, 0x43 | 0x44) => {
                out.tag(Role::Bytes, format_args!("0x{v:x}"))?
            }
            Operand::Imm(v) => out.hex(*v)?,
            Operand::Index(v) => out.tag(Role::Index, v)?,
            Operand::Depth(v) => out.tag(Role::Depth, v)?,
            Operand::Bytes(b) if i.code == 14 => {
                for (idx, d) in depths(b).enumerate() {
                    if idx != 0 {
                        out.write_char(' ')?;
                    }
                    out.tag(Role::Depth, d.map_err(|_| core::fmt::Error)?)?;
                }
            }
            Operand::Bytes(b) => out.tag(Role::Bytes, format_args!("{b:x?}"))?,
            _ => return Err(core::fmt::Error),
        }
    }
    Ok(())
}

mod compact;
mod inst;
pub use compact::{CompactDecoder, CompactInstruction};
pub use inst::Inst;
#[cfg(feature = "info")]
pub use inst::effects_inst;
#[cfg(feature = "encode")]
pub use inst::encode_inst;
#[cfg(feature = "format")]
pub use inst::format_inst;
