#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![doc=include_str!("../README.md")]
use Operand::{Imm, Mem, Reg, Signed, Target as To};
use varcha_core::{
    Error, Flow, Instruction, Memory, Operand, Profile, Result, State, Target, require,
};
/// 32-bit big-endian classic PowerPC profile.
pub const PPC32: Profile = Profile::new(Target::Power, 32);
/// 64-bit big-endian classic Power / PowerPC profile.
pub const PPC64: Profile = Profile::new(Target::Power, 64);
/// Default Power profile ([`PPC64`]).
pub const DEFAULT: Profile = PPC64;
/// Option bit enabling little-endian word byte order.
pub const LITTLE_ENDIAN: u64 = 1;
/// Option bit enabling POWER10 (Power ISA 3.1) instructions, including prefixed forms and MMA.
pub const POWER10: u64 = 2;
/// Option bit enabling 32-bit big-endian Variable-Length Encoding (VLE).
pub const VLE: u64 = 4;
/// Classic AltiVec / VMX, as listed in Power ISA 2.03.
pub const VMX: u64 = 8;
/// VSX in Power ISA 2.06, including VMX.
pub const VSX: u64 = 16;
/// Power ISA 2.07 vector extensions, including VSX.
pub const POWER8: u64 = 32;
/// Power ISA 3.0 vector extensions, including POWER8.
pub const POWER9: u64 = 64;
/// Branch-and-link instruction modifier.
pub const LINK: u64 = 1;
/// Absolute-address branch modifier.
pub const ABSOLUTE: u64 = 2;
/// Eight-byte POWER10 prefixed instruction modifier.
pub const PREFIXED: u64 = 4;
/// PC-relative prefixed operand modifier.
pub const PC_RELATIVE: u64 = 8;
/// Instruction reads the Link Register (`LR`).
pub const READ_LR: u64 = 16;
/// Instruction writes the Link Register (`LR`).
pub const WRITE_LR: u64 = 32;
/// Instruction reads the Count Register (`CTR`).
pub const READ_CTR: u64 = 64;
/// Instruction writes the Count Register (`CTR`).
pub const WRITE_CTR: u64 = 128;
/// Instruction reads the Fixed-Point Exception Register (`XER`).
pub const READ_XER: u64 = 256;
/// Instruction writes the Fixed-Point Exception Register (`XER`).
pub const WRITE_XER: u64 = 512;
/// Update-form memory instruction writes back the effective address to the base GPR.
pub const WRITEBACK: u64 = 1024;
/// Recording form (`Rc=1`) updates a condition register field.
pub const RECORD: u64 = 2048;
/// A base register field of `0` denotes the constant zero rather than `r0`.
pub const ZERO_BASE: u64 = 4096;
/// Instruction may read `FPSCR`.
pub const READ_FPSCR: u64 = 8192;
/// Instruction may write `FPSCR`.
pub const WRITE_FPSCR: u64 = 16384;
/// Instruction may read `VSCR`.
pub const READ_VSCR: u64 = 32768;
/// Instruction may write `VSCR`.
pub const WRITE_VSCR: u64 = 65536;
/// Conditional store checks a prior reservation.
pub const READ_RESERVATION: u64 = 1 << 17;
/// A reserve load establishes a reservation or a conditional store clears it.
pub const WRITE_RESERVATION: u64 = 1 << 18;
/// Store updates memory only if a runtime condition succeeds.
pub const CONDITIONAL_STORE: u64 = 1 << 19;
/// Instruction reads the architectural time base register.
pub const READ_TIME_BASE: u64 = 1 << 20;
/// The first operand names an even/odd GPR pair.
pub const GPR_PAIR: u64 = 1 << 21;
/// Hypervisor-only caching-inhibited and guarded indexed transfer.
pub const CACHE_INHIBITED: u64 = 1 << 22;
/// Book II atomic memory operation. See `integer::atomic_info`.
pub const ATOMIC_MEMORY: u64 = 1 << 23;
/// Pseudo-register ID denoting the instruction address in PC-relative operands.
pub const PC: u16 = 32;
/// Register IDs FPR..FPR+32 identify f0..f31. GPRs retain their original IDs.
pub const FPR: u16 = 64;
/// Vector registers v0..v31 alias vs32..vs63.
pub const VR: u16 = 96;
/// Vector-scalar registers vs0..vs63. The lower bank overlaps the FPRs.
pub const VSR: u16 = 128;
/// Eight 512-bit MMA accumulators. The associated VSRs are a separate view.
pub const ACC: u16 = 192;
/// Condition Register field 0 mask (`CR0`, bits 0..3 in architectural numbering).
pub const CR0: u32 = 0xf0000000;
/// Condition Register field 1 mask (`CR1`, bits 4..7 in architectural numbering).
pub const CR1: u32 = CR0 >> 4;
/// Condition Register field 6 mask (`CR6`, bits 24..27 in architectural numbering).
pub const CR6: u32 = CR0 >> 24;
/// Profile option bits in [`varcha_core::Profile::options`].
pub mod opt {
    /// Decode and encode in little-endian byte order.
    pub const LITTLE_ENDIAN: u64 = super::LITTLE_ENDIAN;
    /// Enable POWER10 (Power ISA 3.1) instructions, including prefixed forms and MMA.
    pub const POWER10: u64 = super::POWER10;
    /// Enable big-endian 32-bit Variable-Length Encoding (VLE).
    pub const VLE: u64 = super::VLE;
    /// Enable AltiVec / VMX vector extensions (Power ISA 2.03).
    pub const VMX: u64 = super::VMX;
    /// Enable VSX extensions (Power ISA 2.06), implying VMX.
    pub const VSX: u64 = super::VSX;
    /// Enable Power ISA 2.07 vector extensions, implying VSX.
    pub const POWER8: u64 = super::POWER8;
    /// Enable Power ISA 3.0 vector extensions, implying POWER8.
    pub const POWER9: u64 = super::POWER9;
    /// Option bits of [`crate::DEFAULT`]: none (big-endian classic).
    pub const DEFAULT: u64 = 0;
    /// Every accepted Power bit of [`varcha_core::Profile::options`].
    pub const MASK: u64 = LITTLE_ENDIAN | POWER10 | VLE | VMX | VSX | POWER8 | POWER9;
}
pub mod classic;
mod compact;
pub mod extended;
mod fields;
pub mod fp;
mod inst;
pub mod integer;
#[cfg(feature = "asm")]
mod select;
pub mod system;
pub mod vector;
pub mod vle;
pub use compact::{CompactDecoder, CompactInstruction};
#[cfg(feature = "encode")]
pub use inst::encode_inst;
#[cfg(feature = "format")]
pub use inst::format_inst;
pub use inst::{Inst, effects_inst};
#[cfg(feature = "asm")]
pub use select::select;
pub use vector::mma;
#[inline(always)]
fn address_ref(p: &Profile, a: u64) -> u64 {
    if p.mode == 32 { a as u32 as u64 } else { a }
}
fn address(p: Profile, a: u64) -> u64 {
    address_ref(&p, a)
}
/// Validate a Power profile independently of input bytes.
///
/// Returns [`Error::Unsupported`] if `p.target != Target::Power`, and
/// [`Error::Profile`] for an invalid mode, nonzero extension words, unknown
/// option bits, or incompatible option combinations.
pub fn check_profile(p: Profile) -> Result<()> {
    if p.target != Target::Power {
        return Err(Error::Unsupported);
    }
    if p.extensions != 0
        || p.extensions_1 != 0
        || p.extensions_2 != 0
        || !matches!(p.mode, 32 | 64)
        || p.options & !opt::MASK != 0
        || p.options & VLE != 0 && (p.mode != 32 || p.options != VLE)
        || p.options & (POWER8 | POWER9 | POWER10) != 0 && p.mode != 64
    {
        return Err(Error::Profile);
    }
    Ok(())
}
fn check(p: Profile, ip: u64) -> Result<()> {
    check_profile(p)?;
    if ip & if p.options & VLE != 0 { 1 } else { 3 } != 0 {
        return Err(Error::Alignment);
    }
    if ip != address_ref(&p, ip) {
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
#[inline(always)]
pub(crate) fn read_word(p: &Profile, bytes: &[u8]) -> u32 {
    let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if p.options & LITTLE_ENDIAN != 0 {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PowerHead {
    pub(crate) code: u32,
    pub(crate) flow: Flow,
    pub(crate) available: bool,
    pub(crate) op_count: u8,
}

const _: () = assert!(core::mem::size_of::<PowerHead>() == 8);

#[inline(always)]
const fn pack_head(head: PowerHead) -> u64 {
    (head.code as u64)
        | ((head.flow as u64) << 32)
        | ((head.available as u64) << 40)
        | ((head.op_count as u64) << 48)
}

#[inline(always)]
const fn unpack_flow(bits: u32) -> Flow {
    match bits {
        0 => Flow::Next,
        1 => Flow::Branch,
        2 => Flow::Conditional,
        3 => Flow::Call,
        4 => Flow::Return,
        5 => Flow::Indirect,
        6 => Flow::Trap,
        _ => Flow::Stop,
    }
}

#[inline(always)]
const fn pack_err(err: Error) -> u64 {
    let tag = match err {
        Error::Invalid => 1,
        Error::Unsupported => 2,
        Error::Profile => 3,
        Error::Operand => 4,
        Error::Range => 5,
        Error::Context => 6,
        Error::Alignment => 7,
        Error::Overflow => 8,
        Error::Truncated => 9,
        _ => 1,
    };
    (1u64 << 63) | tag
}

#[cold]
const fn unpack_err(packed: u64) -> Error {
    match packed & 0xf {
        1 => Error::Invalid,
        2 => Error::Unsupported,
        3 => Error::Profile,
        4 => Error::Operand,
        5 => Error::Range,
        6 => Error::Context,
        7 => Error::Alignment,
        8 => Error::Overflow,
        9 => Error::Truncated,
        _ => Error::Invalid,
    }
}

fn head_from_decode(p: &Profile, ip: u64, w0: u32, w1: u32, len: usize) -> Result<PowerHead> {
    let dec = decode_words(*p, ip, w0, w1, len, &[])?;
    Ok(PowerHead {
        code: dec.code,
        flow: dec.flow,
        available: dec.available,
        op_count: dec.operands().len() as u8,
    })
}

#[inline(always)]
pub(crate) fn fetch_words_checked(
    p: &Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(u32, u32, usize)> {
    if ip & if p.options & VLE != 0 { 1 } else { 3 } != 0 {
        return Err(Error::Alignment);
    }
    if ip != address_ref(p, ip) {
        return Err(Error::Range);
    }
    if state != State::default() {
        return Err(Error::Context);
    }
    if p.options & VLE != 0 {
        require(bytes, 2, final_input)?;
        let h = u16::from_be_bytes([bytes[0], bytes[1]]);
        if h & 0x9000 == 0x1000 {
            require(bytes, 4, final_input)?;
            Ok((read_word(p, bytes), 0, 4))
        } else {
            Ok((u32::from(h), 0, 2))
        }
    } else {
        require(bytes, 4, final_input)?;
        let w = read_word(p, bytes);
        if w >> 26 == 1 {
            if p.options & POWER10 == 0 {
                return Err(Error::Unsupported);
            }
            if ip & 63 == 60 {
                return Err(Error::Alignment);
            }
            require(bytes, 8, final_input)?;
            Ok((w, read_word(p, &bytes[4..]), 8))
        } else {
            Ok((w, 0, 4))
        }
    }
}

pub(crate) fn fetch_words(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(u32, u32, usize)> {
    check_profile(p)?;
    fetch_words_checked(&p, bytes, ip, state, final_input)
}

#[inline(always)]
pub(crate) fn recognize_words(
    p: &Profile,
    ip: u64,
    w0: u32,
    w1: u32,
    len: usize,
) -> Result<PowerHead> {
    let packed = recognize_words_packed(p, ip, w0, w1, len);
    if packed & (1u64 << 63) != 0 {
        Err(unpack_err(packed))
    } else {
        Ok(PowerHead {
            code: packed as u32,
            flow: unpack_flow(((packed >> 32) & 0x7) as u32),
            available: (packed >> 40) & 1 != 0,
            op_count: ((packed >> 48) & 0xff) as u8,
        })
    }
}

pub(crate) fn recognize_words_packed(p: &Profile, ip: u64, w0: u32, w1: u32, len: usize) -> u64 {
    match recognize_words_inner(p, ip, w0, w1, len) {
        Ok(head) => pack_head(head),
        Err(err) => pack_err(err),
    }
}

#[inline(always)]
fn recognize_words_inner(p: &Profile, ip: u64, w0: u32, w1: u32, len: usize) -> Result<PowerHead> {
    if p.options & VLE != 0 {
        return head_from_decode(p, ip, w0, w1, len);
    }
    if len == 8 {
        if extended::lookup(w0).is_some() || vector::is_prefixed(w0, w1) {
            return head_from_decode(p, ip, w0, w1, len);
        }
        let ty = w0 & 0xffec_0000;
        let relative = (w0 >> 20) & 1 != 0;
        let op = w1 >> 26;
        let code = 0x0400_0000 | (op << 1) | u32::from(relative);
        let ra = (w1 >> 16) & 31;
        if relative && ra != 0 {
            return Err(Error::Invalid);
        }
        let (expected, _name, width, load) =
            classic::scalar_prefix(op).ok_or(Error::Unsupported)?;
        if ty != expected {
            return Err(Error::Unsupported);
        }
        let op_count = if op == 14 {
            3
        } else {
            if width == 128 {
                integer::pair_ok(w1, load, false)?;
            }
            2
        };
        return Ok(PowerHead {
            code,
            flow: Flow::Next,
            available: true,
            op_count,
        });
    }
    let op = w0 >> 26;
    if extended::lookup(w0).is_some() {
        return head_from_decode(p, ip, w0, w1, len);
    }
    if let Some(sys) = system::lookup(w0) {
        return system::recognize(*p, w0, sys);
    }
    if matches!(op, 4 | 6 | 31 | 57 | 59 | 60 | 61)
        && let Some(recipe) = vector::recipe(w0)
    {
        return match vector::recognize(*p, w0, recipe) {
            Some(res) => res,
            None => head_from_decode(p, ip, w0, w1, len),
        };
    }
    if matches!(op, 4 | 7 | 8 | 12..=15 | 19 | 24..=31 | 46 | 47 | 56 | 62)
        && let Some(form) = integer::form(w0)
    {
        return integer::recognize(*p, w0, form);
    }
    let wide = p.mode == 64;
    let t = (w0 >> 21) & 31;
    let a = (w0 >> 16) & 31;
    match op {
        10 | 11 if t & 2 == 0 && (t & 1 == 0 || wide) => Ok(PowerHead {
            code: (op << 26) | ((t & 1) << 21),
            flow: Flow::Next,
            available: true,
            op_count: 3,
        }),
        16 => {
            let code = w0 & 0xfc00_0003;
            Ok(PowerHead {
                code,
                flow: classic::branch_flow(code, w0),
                available: true,
                op_count: 3,
            })
        }
        18 => Ok(PowerHead {
            code: w0 & 0xfc00_0003,
            flow: if w0 & 1 != 0 {
                Flow::Call
            } else {
                Flow::Branch
            },
            available: true,
            op_count: 1,
        }),
        19 if matches!(
            w0 & 0xfffe,
            0x20 | 0x820 | 0x1020 | 0x1820 | 0x420 | 0xc20 | 0x1420 | 0x1c20
        ) =>
        {
            if w0 & 0x400 != 0 && t & 4 == 0 {
                return Err(Error::Invalid);
            }
            let code = w0 & 0xfc00_07ff;
            Ok(PowerHead {
                code,
                flow: classic::branch_flow(code, w0),
                available: true,
                op_count: 3,
            })
        }
        19 if w0 == 0x4c00_012c => Ok(PowerHead {
            code: w0,
            flow: Flow::Next,
            available: true,
            op_count: 0,
        }),
        20 | 21 | 23 => Ok(PowerHead {
            code: (op << 26) | (w0 & 1),
            flow: Flow::Next,
            available: true,
            op_count: 5,
        }),
        31 if fp::indexed(w0) => fp::recognize_storage(w0),
        48..=55 | 57 | 61 => fp::recognize_storage(w0),
        59 | 63 => fp::recognize_compute(w0),
        32..=45 | 58 | 62 => {
            let ds = op >= 58;
            let (load, update) = if ds {
                if !wide {
                    return Err(Error::Unsupported);
                }
                match (op, w0 & 3) {
                    (58, 0) => (true, false),
                    (58, 1) => (true, true),
                    (58, 2) => (true, false),
                    (62, 0) => (false, false),
                    (62, 1) => (false, true),
                    _ => return Err(Error::Unsupported),
                }
            } else {
                (op & 4 == 0, op & 1 != 0)
            };
            if update && (a == 0 || (load && t == a)) {
                return Err(Error::Invalid);
            }
            Ok(PowerHead {
                code: if ds { (op << 26) | (w0 & 3) } else { op << 26 },
                flow: Flow::Next,
                available: true,
                op_count: 2,
            })
        }
        _ => Err(Error::Unsupported),
    }
}
pub(crate) fn decode_words<'a>(
    p: Profile,
    ip: u64,
    w0: u32,
    w1: u32,
    len: usize,
    raw: &'a [u8],
) -> Result<Instruction<'a>> {
    let mut i = Instruction::new(p, ip, &[], 0, "");
    if p.options & VLE != 0 {
        vle::decode(&mut i, w0)?;
    } else if len == 8 {
        prefixed(&mut i, w0, w1)?;
    } else {
        classic(&mut i, w0)?;
    }
    i.bytes = raw;
    i.advance = len as u64;
    Ok(i)
}
/// Decode one Power instruction (2- or 4-byte VLE, 4-byte classic, or 8-byte POWER10 prefixed).
///
/// Rejects nondefault [`State`] with [`Error::Context`], misaligned addresses
/// and POWER10 prefixes starting at byte 60 of a 64-byte block with
/// [`Error::Alignment`], and out-of-range 32-bit addresses with [`Error::Range`].
pub fn decode(
    p: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    let (w0, w1, len) = fetch_words(p, bytes, ip, state, final_input)?;
    let i = decode_words(p, ip, w0, w1, len, &bytes[..len])?;
    Ok((i, state))
}
/// Validate and canonicalize `i` by encoding and re-decoding at `i.ip`.
///
/// Returns an owned [`Instruction<'static>`] with empty `bytes`. Rejects
/// unavailable instructions with [`Error::Profile`] and nonzero
/// `opcode_offset` with [`Error::Operand`].
#[cfg(feature = "encode")]
pub fn exact(i: &Instruction<'_>) -> Result<Instruction<'static>> {
    check_profile(i.profile)?;
    if !i.available {
        return Err(Error::Profile);
    }
    if i.opcode_offset != 0 {
        return Err(Error::Operand);
    }
    let mut raw = [0u8; 8];
    let len = encode(i, i.ip, &mut raw)?;
    let (w0, w1, flen) = fetch_words(i.profile, &raw[..len], i.ip, State::default(), true)?;
    debug_assert_eq!(len, flen);
    let decoded = decode_words(i.profile, i.ip, w0, w1, len, &[])?;
    if decoded.code != i.code
        || decoded.mnemonic != i.mnemonic
        || decoded.operands != i.operands
        || decoded.modifiers != i.modifiers
    {
        return Err(Error::Operand);
    }
    Ok(decoded)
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
