#![no_std]
#![forbid(unsafe_code)]
#![doc=include_str!("../README.md")]
use Operand::{Imm, Mem, Reg, Signed, Target as To};
use varcha_core::{
    Error, Flow, Instruction, Memory, Operand, Profile, Result, State, Target, require,
};
pub const PPC32: Profile = Profile::new(Target::Power, 32);
pub const PPC64: Profile = Profile::new(Target::Power, 64);
pub const DEFAULT: Profile = PPC64;
pub const LITTLE_ENDIAN: u64 = 1;
pub const POWER10: u64 = 2;
pub const VLE: u64 = 4;
/// Classic AltiVec / VMX, as listed in Power ISA 2.03.
pub const VMX: u64 = 8;
/// VSX in Power ISA 2.06, including VMX.
pub const VSX: u64 = 16;
/// Power ISA 2.07 vector extensions, including VSX.
pub const POWER8: u64 = 32;
/// Power ISA 3.0 vector extensions, including POWER8.
pub const POWER9: u64 = 64;
pub const LINK: u64 = 1;
pub const ABSOLUTE: u64 = 2;
pub const PREFIXED: u64 = 4;
pub const PC_RELATIVE: u64 = 8;
pub const READ_LR: u64 = 16;
pub const WRITE_LR: u64 = 32;
pub const READ_CTR: u64 = 64;
pub const WRITE_CTR: u64 = 128;
pub const READ_XER: u64 = 256;
pub const WRITE_XER: u64 = 512;
pub const WRITEBACK: u64 = 1024;
pub const RECORD: u64 = 2048;
pub const ZERO_BASE: u64 = 4096;
pub const READ_FPSCR: u64 = 8192;
pub const WRITE_FPSCR: u64 = 16384;
pub const READ_VSCR: u64 = 32768;
pub const WRITE_VSCR: u64 = 65536;
/// Conditional store checks a prior reservation.
pub const READ_RESERVATION: u64 = 1 << 17;
/// A reserve load establishes a reservation or a conditional store clears it.
pub const WRITE_RESERVATION: u64 = 1 << 18;
pub const CONDITIONAL_STORE: u64 = 1 << 19;
pub const READ_TIME_BASE: u64 = 1 << 20;
/// The first operand names an even/odd GPR pair.
pub const GPR_PAIR: u64 = 1 << 21;
/// Hypervisor-only caching-inhibited and guarded indexed transfer.
pub const CACHE_INHIBITED: u64 = 1 << 22;
/// Book II atomic memory operation. See `integer::atomic_info`.
pub const ATOMIC_MEMORY: u64 = 1 << 23;
pub const PC: u16 = 32;
/// Register IDs FPR..FPR+32 identify f0..f31. GPRs retain their original IDs.
pub const FPR: u16 = 64;
/// Vector registers v0..v31 alias vs32..vs63.
pub const VR: u16 = 96;
/// Vector-scalar registers vs0..vs63. The lower bank overlaps the FPRs.
pub const VSR: u16 = 128;
/// Eight 512-bit MMA accumulators. The associated VSRs are a separate view.
pub const ACC: u16 = 192;
pub const CR0: u32 = 0xf0000000;
pub const CR1: u32 = CR0 >> 4;
pub const CR6: u32 = CR0 >> 24;
pub mod classic;
pub mod extended;
mod fields;
pub mod fp;
pub mod integer;
pub mod system;
pub mod vector;
pub mod vle;
pub use vector::mma;
fn address(p: Profile, a: u64) -> u64 {
    if p.mode == 32 { a as u32 as u64 } else { a }
}
fn check(p: Profile, ip: u64) -> Result<()> {
    if p.target != Target::Power
        || p.extensions != 0
        || p.extensions_hi != 0
        || p.extensions_2 != 0
        || !matches!(p.mode, 32 | 64)
        || p.options & !(LITTLE_ENDIAN | VLE | VMX | VSX | POWER8 | POWER9 | POWER10) != 0
        || p.options & VLE != 0 && (p.mode != 32 || p.options != VLE)
        || p.options & (POWER8 | POWER9 | POWER10) != 0 && p.mode != 64
    {
        return Err(Error::Profile);
    }
    if ip & if p.options & VLE != 0 { 1 } else { 3 } != 0 {
        return Err(Error::Alignment);
    }
    if ip != address(p, ip) {
        return Err(Error::Range);
    }
    Ok(())
}
fn g(x: u32) -> Operand<'static> {
    Reg((x & 31) as u16)
}
fn vg(x: u32) -> Operand<'static> {
    g((x & 15) + if x & 8 != 0 { 16 } else { 0 })
}
fn set<'a>(
    i: &mut Instruction<'a>,
    code: u32,
    mnemonic: &'static str,
    ops: &[Operand<'a>],
    reads: u8,
    writes: u8,
) {
    i.code = code;
    i.mnemonic = mnemonic;
    i.operands[..ops.len()].copy_from_slice(ops);
    i.effects.reads = reads;
    i.effects.writes = writes;
}
fn sign(v: u64, bits: u32) -> i64 {
    ((v << (64 - bits)) as i64) >> (64 - bits)
}
fn destination(i: &Instruction<'_>, d: i64, absolute: bool) -> Operand<'static> {
    To(address(
        i.profile,
        if absolute {
            d as u64
        } else {
            i.ip.wrapping_add_signed(d)
        },
    ))
}
fn link(i: &mut Instruction<'_>, lk: bool, flow: Flow) {
    i.flow = if lk {
        i.modifiers |= LINK | WRITE_LR;
        Flow::Call
    } else {
        flow
    }
}
fn record(i: &mut Instruction<'_>) {
    i.modifiers |= RECORD | READ_XER;
    i.effects.written |= CR0
}
fn transfer(
    i: &mut Instruction<'_>,
    name: &'static str,
    code: u32,
    t: Operand<'static>,
    mem: Memory,
    load: bool,
) {
    set(
        i,
        code,
        name,
        &[t, Mem(mem)],
        if load { 2 } else { 1 },
        if load { 1 } else { 2 },
    )
}
fn displacement(w: u32, width: u16, ds: bool) -> Memory {
    Memory {
        base: (w >> 16 & 31) as u16,
        width,
        displacement: sign(u64::from(if ds { w & !3 } else { w }), 16),
        ..Memory::default()
    }
}
fn prefixed(i: &mut Instruction<'_>, prefix: u32, w: u32) -> Result<()> {
    if let Some(f) = extended::lookup(prefix) {
        return extended::decode(i, w, f);
    }
    if let Some(result) = vector::decode_prefix(i, prefix, w) {
        return result;
    }
    let ty = prefix & 0xffec0000;
    let relative = prefix >> 20 & 1 != 0;
    let op = w >> 26;
    let code = 0x04000000 | op << 1 | relative as u32;
    let d = sign(
        (u64::from(prefix & 0x3ffff) << 16) | u64::from(w & 65535),
        34,
    );
    let ra = w >> 16 & 31;
    let rt = g(w >> 21);
    if relative && ra != 0 {
        return Err(Error::Invalid);
    }
    i.modifiers |= PREFIXED;
    if relative {
        i.modifiers |= PC_RELATIVE
    } else if ra == 0 {
        i.modifiers |= ZERO_BASE
    }
    let target = i.ip.wrapping_add_signed(d);
    let (expected, name, width, load) = classic::scalar_prefix(op).ok_or(Error::Unsupported)?;
    if ty != expected {
        return Err(Error::Unsupported);
    }
    if op == 14 {
        set(
            i,
            code,
            name,
            &[rt, g(ra), if relative { To(target) } else { Signed(d) }],
            if ra == 0 { 0 } else { 2 },
            1,
        );
    } else {
        if width == 128 {
            integer::pair(i, w, load, false)?;
        }
        let mem = Memory {
            width,
            base: if relative { PC } else { ra as u16 },
            displacement: if relative { 0 } else { d },
            target: relative.then_some(target),
            ..Memory::default()
        };
        let reg = if (48..=54).contains(&op) {
            fp::f(w >> 21)
        } else {
            rt
        };
        transfer(i, name, code, reg, mem, load)
    }
    Ok(())
}
fn classic(i: &mut Instruction<'_>, w: u32) -> Result<()> {
    let op = w >> 26;
    if let Some(f) = extended::lookup(w) {
        return extended::decode(i, w, f);
    }
    if let Some(op) = system::lookup(w) {
        return system::decode(i, w, op);
    }
    if matches!(op, 4 | 6 | 31 | 57 | 59 | 60 | 61)
        && let Some(recipe) = vector::recipe(w)
    {
        return vector::decode(i, w, recipe);
    }
    if matches!(op, 4 | 7 | 8 | 12..=15 | 19 | 24..=31 | 46 | 47 | 56 | 62)
        && let Some(form) = integer::form(w)
    {
        return integer::decode(i, w, form);
    }
    let code = op << 26;
    let wide = i.profile.mode == 64;
    let t = w >> 21 & 31;
    let a = w >> 16 & 31;
    let b = w >> 11 & 31;
    let rt = g(t);
    let ra = g(a);
    let rb = g(b);
    let signed = Signed(sign(w as u64, 16));
    let imm = Imm((w & 65535) as u64);
    let bit = w & 1 != 0;
    match op {
        10 | 11 if t & 2 == 0 && (t & 1 == 0 || wide) => {
            let name = match (op, t & 1) {
                (10, 0) => "cmplwi",
                (10, 1) => "cmpldi",
                (11, 0) => "cmpwi",
                _ => "cmpdi",
            };
            set(
                i,
                code | (t & 1) << 21,
                name,
                &[
                    Imm((t >> 2) as u64),
                    ra,
                    if op == 11 { signed } else { imm },
                ],
                2,
                0,
            );
            i.effects.written = CR0 >> ((t >> 2) * 4);
            i.modifiers |= READ_XER
        }
        16 | 18 => {
            let absolute = w & 2 != 0;
            let d = sign((w & !3) as u64, if op == 18 { 26 } else { 16 });
            let dst = destination(i, d, absolute);
            if absolute {
                i.modifiers |= ABSOLUTE
            }
            if op == 18 {
                set(
                    i,
                    w & 0xfc000003,
                    ["b", "bl", "ba", "bla"][(w & 3) as usize],
                    &[dst],
                    0,
                    0,
                );
                link(i, bit, Flow::Branch)
            } else {
                set(
                    i,
                    w & 0xfc000003,
                    ["bc", "bcl", "bca", "bcla"][(w & 3) as usize],
                    &[Imm(t as u64), Imm(a as u64), dst],
                    0,
                    0,
                );
                classic::apply_branch(i, w);
            }
        }
        19 if matches!(
            w & 0xfffe,
            0x20 | 0x820 | 0x1020 | 0x1820 | 0x420 | 0xc20 | 0x1420 | 0x1c20
        ) =>
        {
            let ctr = w & 0x400 != 0;
            if ctr && t & 4 == 0 {
                return Err(Error::Invalid);
            }
            let name = match (ctr, bit) {
                (false, false) => "bclr",
                (true, false) => "bcctr",
                (false, true) => "bclrl",
                _ => "bcctrl",
            };
            set(
                i,
                w & 0xfc0007ff,
                name,
                &[Imm(t as u64), Imm(a as u64), Imm((b & 3) as u64)],
                0,
                0,
            );
            classic::apply_branch(i, w);
        }
        19 if w == 0x4c00012c => set(i, w, "isync", &[], 0, 0),
        20 | 21 | 23 => {
            let name = match (op, bit) {
                (20, false) => "rlwimi",
                (20, true) => "rlwimi.",
                (21, false) => "rlwinm",
                (21, true) => "rlwinm.",
                (23, false) => "rlwnm",
                _ => "rlwnm.",
            };
            set(
                i,
                code | (w & 1),
                name,
                &[
                    ra,
                    rt,
                    if op == 23 { rb } else { Imm(b as u64) },
                    Imm((w >> 6 & 31) as u64),
                    Imm((w >> 1 & 31) as u64),
                ],
                if op == 23 {
                    6
                } else if op == 20 {
                    3
                } else {
                    2
                },
                1,
            );
            if bit {
                record(i)
            }
        }
        31 if fp::indexed(w) => return fp::storage(i, w),
        48..=55 | 57 | 61 => return fp::storage(i, w),
        59 | 63 => return fp::compute(i, w),
        32..=45 | 58 | 62 => {
            let ds = op >= 58;
            let (name, width, load, update) = if ds {
                if !wide {
                    return Err(Error::Unsupported);
                }
                match (op, w & 3) {
                    (58, 0) => ("ld", 64, true, false),
                    (58, 1) => ("ldu", 64, true, true),
                    (58, 2) => ("lwa", 32, true, false),
                    (62, 0) => ("std", 64, false, false),
                    (62, 1) => ("stdu", 64, false, true),
                    _ => return Err(Error::Unsupported),
                }
            } else {
                let name = [
                    "lwz", "lwzu", "lbz", "lbzu", "stw", "stwu", "stb", "stbu", "lhz", "lhzu",
                    "lha", "lhau", "sth", "sthu",
                ][(op - 32) as usize];
                (
                    name,
                    if op >= 40 {
                        16
                    } else if op & 2 != 0 {
                        8
                    } else {
                        32
                    },
                    op & 4 == 0,
                    op & 1 != 0,
                )
            };
            if update {
                if a == 0 || load && t == a {
                    return Err(Error::Invalid);
                }
                i.modifiers |= WRITEBACK
            }
            if a == 0 {
                i.modifiers |= ZERO_BASE
            }
            transfer(
                i,
                name,
                if ds { code | (w & 3) } else { code },
                rt,
                displacement(w, width, ds),
                load,
            )
        }
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}
pub fn decode(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    check(p, ip)?;
    if state != State::default() {
        return Err(Error::Context);
    }
    let word = |b: &[u8]| {
        let arr = [b[0], b[1], b[2], b[3]];
        if p.options & LITTLE_ENDIAN != 0 {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };
    let mut i = Instruction::new(p, ip, &[], 0, "");
    if p.options & VLE != 0 {
        require(bytes, 2, final_input)?;
        let h = u16::from_be_bytes([bytes[0], bytes[1]]);
        if h & 0x9000 == 0x1000 {
            require(bytes, 4, final_input)?;
            vle::decode(&mut i, word(bytes))?;
            i.bytes = &bytes[..4]
        } else {
            vle::decode(&mut i, h as u32)?;
            i.bytes = &bytes[..2]
        }
    } else {
        require(bytes, 4, final_input)?;
        let w = word(bytes);
        if w >> 26 == 1 {
            if p.options & POWER10 == 0 {
                return Err(Error::Unsupported);
            }
            if ip & 63 == 60 {
                return Err(Error::Alignment);
            }
            require(bytes, 8, final_input)?;
            prefixed(&mut i, w, word(&bytes[4..]))?;
            i.bytes = &bytes[..8]
        } else {
            classic(&mut i, w)?;
            i.bytes = &bytes[..4]
        }
    }
    i.advance = i.bytes.len() as u64;
    Ok((i, state))
}
#[cfg(feature = "encode")]
mod encoder;
#[cfg(feature = "encode")]
pub use encoder::encode;
#[cfg(feature = "asm")]
pub use encoder::{addi, branch};
#[cfg(feature = "format")]
mod print;
#[cfg(feature = "format")]
pub use print::{format, format_aliases, render};
