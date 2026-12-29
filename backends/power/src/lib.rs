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
/// Microsoft Xenon (Xbox 360) 128-register VMX128 vector and cache extensions.
pub const VMX128: u64 = 128;
/// 64-bit big-endian Xenon profile (`PPC64` with [`VMX128`]).
pub const XENON: Profile = PPC64.with_options(VMX128);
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
/// Upper bank of Xenon VMX128 vector registers (`v32..v127` = `VR_HIGH..VR_HIGH + 96`).
pub const VR_HIGH: u16 = 200;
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
    /// Enable Microsoft Xenon (Xbox 360) 128-register VMX128 vector and cache extensions.
    pub const VMX128: u64 = super::VMX128;
    /// Option bits of [`crate::DEFAULT`]: none (big-endian classic).
    pub const DEFAULT: u64 = 0;
    /// Every accepted Power bit of [`varcha_core::Profile::options`].
    pub const MASK: u64 = LITTLE_ENDIAN | POWER10 | VLE | VMX | VSX | POWER8 | POWER9 | VMX128;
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
pub mod vmx128;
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
        || p.options & VMX128 != 0 && p.options & (VLE | VSX | POWER8 | POWER9 | POWER10) != 0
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
    if i.profile.options & VMX128 != 0
        && matches!(op, 4 | 5 | 6 | 31)
        && let Some(d) = vmx128::lookup_word(w)?
    {
        return vmx128::decode_desc(i, w, d);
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
const fn ok_head(code: u32, flow: Flow, available: bool, op_count: u8) -> u64 {
    (code as u64) | ((flow as u64) << 32) | ((available as u64) << 40) | ((op_count as u64) << 48)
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
#[inline(never)]
pub(crate) const fn unpack_err(packed: u64) -> Error {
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

#[inline(always)]
pub(crate) fn unpack_packed_head(packed: u64) -> Result<PowerHead> {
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

#[cold]
#[inline(never)]
fn head_from_decode_packed(mode: u32, options: u64, ip: u64, w0: u32, w1: u32, len: usize) -> u64 {
    let p = Profile::new(Target::Power, mode).with_options(options);
    match decode_words(p, ip, w0, w1, len, &[]) {
        Ok(dec) => ok_head(
            dec.code,
            dec.flow,
            dec.available,
            dec.operands().len() as u8,
        ),
        Err(err) => pack_err(err),
    }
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
    unpack_packed_head(recognize_words_packed(p, ip, w0, w1, len))
}

#[inline(always)]
pub(crate) fn recognize_words_packed(p: &Profile, ip: u64, w0: u32, w1: u32, len: usize) -> u64 {
    if p.options & VLE != 0 {
        return head_from_decode_packed(p.mode, p.options, ip, w0, w1, len);
    }
    if len == 8 {
        recognize_prefixed_8b_mode_opts(p.mode, p.options, ip, w0, w1)
    } else {
        recognize_classic_4b_mode_opts(p.mode, p.options, w0)
    }
}

#[inline(always)]
const fn vec_has_vmx(opts: u64) -> bool {
    opts & (VMX | VMX128 | VSX | POWER8 | POWER9 | POWER10) != 0
}

#[inline(always)]
const fn vec_has_vsx(opts: u64) -> bool {
    opts & (VSX | POWER8 | POWER9 | POWER10) != 0
}

#[inline(always)]
const fn vec_has_p8(opts: u64) -> bool {
    opts & (POWER8 | POWER9 | POWER10) != 0
}

#[inline(always)]
const fn vec_has_p9(opts: u64) -> bool {
    opts & (POWER9 | POWER10) != 0
}

#[inline(always)]
const fn pnop_suffix_allowed(w: u32) -> bool {
    let x = (w >> 1) & 1023;
    !match w >> 26 {
        0 => x == 256,
        16 | 18 => true,
        17 => matches!(w & 3, 1 | 2),
        19 => matches!(x, 16 | 528 | 560 | 18 | 82 | 146 | 274 | 306),
        31 => matches!(x, 146 | 178) && (w & 0x10000) == 0,
        _ => false,
    }
}

#[inline(always)]
pub(crate) fn recognize_prefixed_8b_mode_opts(
    mode: u32,
    opts: u64,
    ip: u64,
    w0: u32,
    w1: u32,
) -> u64 {
    if w0 == 0x0700_0000 {
        return if opts & POWER10 == 0 {
            pack_err(Error::Unsupported)
        } else {
            ok_head(0x0700_0000, Flow::Next, pnop_suffix_allowed(w1), 1)
        };
    }
    match w0 >> 24 {
        4 => {
            let rel = (w0 >> 20) & 1;
            let op = w1 >> 26;
            if rel != 0 && (w1 & 0x001f_0000) != 0 {
                return pack_err(Error::Invalid);
            }
            match op {
                42 | 43 | 46 | 47 | 50 | 51 | 54 | 55 | 58 | 62 => {
                    if opts & POWER10 == 0 {
                        return pack_err(Error::Unsupported);
                    }
                    if (w0 & 0xffec_0000) != 0x0400_0000 {
                        return pack_err(Error::Invalid);
                    }
                    let code_op = if op == 51 || op == 55 { op - 1 } else { op };
                    ok_head(0x0400_0080 | (code_op << 1) | rel, Flow::Next, true, 2)
                }
                41 | 56 | 57 | 60 | 61 => {
                    if (w0 & 0xffec_0000) != 0x0400_0000 {
                        return pack_err(Error::Unsupported);
                    }
                    if (op == 56 || op == 60)
                        && let Err(e) = integer::pair_ok(w1, op == 56, false)
                    {
                        return pack_err(e);
                    }
                    ok_head(0x0400_0000 | (op << 1) | rel, Flow::Next, true, 2)
                }
                _ => pack_err(Error::Unsupported),
            }
        }
        6 => {
            let rel = (w0 >> 20) & 1;
            let op = w1 >> 26;
            if rel != 0 && (w1 & 0x001f_0000) != 0 {
                return pack_err(Error::Invalid);
            }
            if !matches!(
                op,
                14 | 32 | 34 | 36 | 38 | 40 | 42 | 44 | 48 | 50 | 52 | 54
            ) || (w0 & 0xffec_0000) != 0x0600_0000
            {
                return pack_err(Error::Unsupported);
            }
            ok_head(
                0x0400_0000 | (op << 1) | rel,
                Flow::Next,
                true,
                if op == 14 { 3 } else { 2 },
            )
        }
        _ => head_from_decode_packed(mode, opts, ip, w0, w1, 8),
    }
}

#[inline(always)]
fn recognize_op31_packed(mode: u32, opts: u64, w0: u32) -> u64 {
    if opts & VMX128 != 0
        && let Some(packed) = vmx128::recognize_packed(w0)
    {
        return packed;
    }
    let xo = (w0 >> 1) & 1023;
    let wide = mode == 64;
    let t = (w0 >> 21) & 31;
    let a = (w0 >> 16) & 31;
    let rc = w0 & 1;
    const X: u32 = 31 << 26;
    if xo & 31 == 15 {
        return if rc != 0 {
            pack_err(Error::Invalid)
        } else {
            ok_head(X | 30, Flow::Next, true, 4)
        };
    }
    match xo {
        // Logical & shift (10-bit XO, Rc, 3 operands)
        28 | 60 | 444 | 412 | 316 | 124 | 476 | 284 | 24 | 536 | 792 => {
            ok_head(X | (xo << 1) | rc, Flow::Next, true, 3)
        }
        27 | 539 | 794 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (xo << 1) | rc, Flow::Next, true, 3)
            }
        }
        // High multiplies (10-bit XO, Rc, 3 operands)
        11 | 75 => ok_head(X | (xo << 1) | rc, Flow::Next, true, 3),
        9 | 73 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (xo << 1) | rc, Flow::Next, true, 3)
            }
        }
        // 9-bit XO arithmetic (OE in bit 10, Rc in bit 0, 3 operands)
        8 | 10 | 40 | 136 | 138 | 266 | 235 | 395 | 427 | 459 | 491 | 520 | 522 | 552 | 648
        | 650 | 778 | 747 | 907 | 939 | 971 | 1003 => {
            ok_head(X | (xo << 1) | rc, Flow::Next, true, 3)
        }
        233 | 393 | 425 | 457 | 489 | 745 | 905 | 937 | 969 | 1001 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (xo << 1) | rc, Flow::Next, true, 3)
            }
        }
        // 9-bit XO arithmetic (OE in bit 10, Rc in bit 0, 2 operands, RB reserved)
        104 | 200 | 202 | 232 | 234 | 616 | 712 | 714 | 744 | 746 => {
            if w0 & 0x0000_f800 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1) | rc, Flow::Next, true, 2)
            }
        }
        // Modulo (P9+, Rc=0)
        267 | 779 => {
            if !vec_has_p9(opts) {
                pack_err(Error::Unsupported)
            } else if rc != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 3)
            }
        }
        265 | 777 => {
            if !wide || !vec_has_p9(opts) {
                pack_err(Error::Unsupported)
            } else if rc != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 3)
            }
        }
        // Counts & sign extends (Rc, 2 operands, RB reserved)
        26 | 922 | 954 => {
            if w0 & 0x0000_f800 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1) | rc, Flow::Next, true, 2)
            }
        }
        58 | 986 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else if w0 & 0x0000_f800 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1) | rc, Flow::Next, true, 2)
            }
        }
        538 => {
            if !vec_has_p9(opts) {
                pack_err(Error::Unsupported)
            } else if w0 & 0x0000_f800 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1) | rc, Flow::Next, true, 2)
            }
        }
        570 => {
            if !wide || !vec_has_p9(opts) {
                pack_err(Error::Unsupported)
            } else if w0 & 0x0000_f800 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1) | rc, Flow::Next, true, 2)
            }
        }
        // Immediate shifts
        824 => ok_head(X | (xo << 1) | rc, Flow::Next, true, 3),
        826 | 827 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (826 << 1) | rc, Flow::Next, true, 3)
            }
        }
        890 | 891 => {
            if !wide || !vec_has_p9(opts) {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (890 << 1) | rc, Flow::Next, true, 3)
            }
        }
        // popcnt / prty / cmpb / bpermd
        122 | 378 | 154 => {
            if w0 & 0x0000_f801 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        506 | 186 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else if w0 & 0x0000_f801 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        508 => {
            if rc != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 3)
            }
        }
        252 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else if rc != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 3)
            }
        }
        // Compares
        0 | 32 => {
            if w0 & 0x0040_0001 != 0 {
                pack_err(Error::Invalid)
            } else if (w0 & 0x0020_0000) != 0 && !wide {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 4)
            }
        }
        // CR / SPR / TB moves
        19 => {
            if w0 & (1 << 20) != 0 {
                if w0 & 0x0000_0801 != 0 {
                    pack_err(Error::Invalid)
                } else {
                    ok_head(X | (19 << 1) | (1 << 20), Flow::Next, true, 2)
                }
            } else if w0 & 0x001f_f801 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (19 << 1), Flow::Next, true, 1)
            }
        }
        144 => {
            let one = w0 & (1 << 20);
            let bad = if one != 0 { 0x0000_0801 } else { 0x0010_0801 };
            if w0 & bad != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (144 << 1) | one, Flow::Next, true, 2)
            }
        }
        339 | 467 => {
            if rc != 0 {
                return pack_err(Error::Invalid);
            }
            let write = xo == 467;
            let n = (((w0 >> 16) & 31) | ((w0 >> 6) & 992)) as u16;
            let avail = matches!(n, 1 | 8 | 9 | 256)
                || (!write && matches!(n, 268 | 269))
                || system::Spr::from_number(n)
                    .and_then(|s| s.access(write))
                    .is_some();
            ok_head(X | (xo << 1), Flow::Next, avail, 2)
        }
        371 => {
            if rc != 0 {
                pack_err(Error::Invalid)
            } else if !matches!(((w0 >> 16) & 31) | ((w0 >> 6) & 992), 268 | 269) {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (371 << 1), Flow::Next, true, 2)
            }
        }
        // sync
        598 => {
            if w0 & 0x031c_f801 != 0 {
                return pack_err(Error::Invalid);
            }
            let op_count = match (t, a) {
                (0, 0) => 0,
                (1 | 2 | 4 | 5, 0) | (1, 1) | (0, 2 | 3) => 2,
                _ => return pack_err(Error::Invalid),
            };
            ok_head(X | (598 << 1), Flow::Next, true, op_count)
        }
        // Cache ops
        54 | 982 | 1014 => {
            if w0 & 0x03e0_0001 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 1)
            }
        }
        86 => {
            if w0 & 0x0300_0001 != 0 {
                return pack_err(Error::Invalid);
            }
            let available = match t {
                2 | 5 | 7 => false,
                3 if !vec_has_p9(opts) => return pack_err(Error::Unsupported),
                4.. if opts & POWER10 == 0 => return pack_err(Error::Unsupported),
                _ => true,
            };
            ok_head(X | (86 << 1), Flow::Next, available, 2)
        }
        246 | 278 => {
            if rc != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        // Integer indexed loads/stores
        87 | 279 | 343 | 23 | 215 | 407 | 151 | 790 | 918 | 534 | 662 => {
            if rc != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        119 | 311 | 375 | 55 => {
            if rc != 0 || a == 0 || t == a {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        247 | 439 | 183 => {
            if rc != 0 || a == 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        21 | 149 | 341 | 532 | 660 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else if rc != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        53 | 373 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else if rc != 0 || a == 0 || t == a {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        181 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else if rc != 0 || a == 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        // Reservation loads/stores
        52 | 116 | 20 => ok_head(X | (xo << 1), Flow::Next, true, 3),
        84 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (84 << 1), Flow::Next, true, 3)
            }
        }
        276 => {
            if !wide || !vec_has_p8(opts) {
                pack_err(Error::Unsupported)
            } else if let Err(e) = integer::pair_ok(w0, true, true) {
                pack_err(e)
            } else {
                ok_head(X | (276 << 1), Flow::Next, true, 3)
            }
        }
        694 | 726 | 150 => {
            if rc == 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1) | 1, Flow::Next, true, 2)
            }
        }
        214 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else if rc == 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (214 << 1) | 1, Flow::Next, true, 2)
            }
        }
        182 => {
            if !wide || !vec_has_p8(opts) {
                pack_err(Error::Unsupported)
            } else if rc == 0 {
                pack_err(Error::Invalid)
            } else if let Err(e) = integer::pair_ok(w0, false, true) {
                pack_err(e)
            } else {
                ok_head(X | (182 << 1) | 1, Flow::Next, true, 2)
            }
        }
        // FP indexed loads/stores
        535 | 599 | 663 | 727 | 855 | 887 | 983 => {
            if rc != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        567 | 631 | 695 | 759 => {
            if rc != 0 || a == 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        791 | 919 => {
            if rc != 0 || (t & 1) != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        // VMX indexed loads/stores
        7 | 39 | 71 | 103 | 135 | 167 | 199 | 231 | 359 | 487 => {
            if !vec_has_vmx(opts) || rc != 0 {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        // VSX indexed loads/stores (bit 0 is TX)
        332 | 588 | 716 | 780 | 844 | 908 | 972 => {
            if !vec_has_vsx(opts) {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        // P8 VSX indexed & GPR-VSR moves
        12 | 76 | 140 | 524 | 652 => {
            if !vec_has_p8(opts) {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        51 | 115 | 179 | 211 | 243 => {
            if !vec_has_p8(opts) {
                pack_err(Error::Unsupported)
            } else if w0 & 0x0000_f800 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        // P9 VSX indexed & GPR-VSR moves
        268 | 396 | 364 | 812 | 876 | 940 | 1004 => {
            if !vec_has_p9(opts) {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        307 | 403 => {
            if !vec_has_p9(opts) {
                pack_err(Error::Unsupported)
            } else if w0 & 0x0000_f800 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(X | (xo << 1), Flow::Next, true, 2)
            }
        }
        435 => {
            if !vec_has_p9(opts) {
                pack_err(Error::Unsupported)
            } else {
                ok_head(X | (435 << 1), Flow::Next, true, 3)
            }
        }
        _ => head_from_decode_packed(mode, opts, 0, w0, 0, 4),
    }
}

#[inline(always)]
fn recognize_op4_packed(mode: u32, opts: u64, w0: u32) -> u64 {
    if opts & VMX128 != 0
        && let Some(packed) = vmx128::recognize_packed(w0)
    {
        return packed;
    }
    let k = w0 & 2047;
    let k6 = k & 63;
    const BASE: u32 = 4 << 26;
    match k6 {
        48 | 49 | 51 => {
            return if mode != 64 || !vec_has_p9(opts) {
                pack_err(Error::Unsupported)
            } else {
                ok_head(BASE | k6, Flow::Next, true, 4)
            };
        }
        0x20..=0x22 | 0x24..=0x2b | 0x2e | 0x2f => {
            return if !vec_has_vmx(opts) {
                pack_err(Error::Unsupported)
            } else {
                ok_head(BASE | k6, Flow::Next, true, 4)
            };
        }
        0x2c => {
            return if !vec_has_vmx(opts) {
                pack_err(Error::Unsupported)
            } else if w0 & (1 << 10) != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(BASE | 0x2c, Flow::Next, true, 4)
            };
        }
        0x2d | 0x3c..=0x3f => {
            return if !vec_has_p8(opts) {
                pack_err(Error::Unsupported)
            } else {
                ok_head(BASE | k6, Flow::Next, true, 4)
            };
        }
        0x23 | 0x3b => {
            return if !vec_has_p9(opts) {
                pack_err(Error::Unsupported)
            } else {
                ok_head(BASE | k6, Flow::Next, true, 4)
            };
        }
        6 | 7 => {
            let need_ok = match k & 1023 {
                0x006 | 0x046 | 0x086 | 0x0c6 | 0x1c6 | 0x206 | 0x246 | 0x286 | 0x2c6 | 0x306
                | 0x346 | 0x386 | 0x3c6 => vec_has_vmx(opts),
                0x0c7 | 0x2c7 | 0x3c7 => vec_has_p8(opts),
                0x007 | 0x047 | 0x087 | 0x107 | 0x147 | 0x187 => vec_has_p9(opts),
                0x1c7 | 0x287 | 0x387 => opts & POWER10 != 0,
                _ => return pack_err(Error::Unsupported),
            };
            return if !need_ok {
                pack_err(Error::Unsupported)
            } else {
                ok_head(BASE | k, Flow::Next, true, 3)
            };
        }
        _ => {}
    }
    match k {
        0x000 | 0x040 | 0x080 | 0x180 | 0x200 | 0x240 | 0x280 | 0x300 | 0x340 | 0x380 | 0x400
        | 0x440 | 0x480 | 0x580 | 0x600 | 0x640 | 0x680 | 0x700 | 0x740 | 0x780 | 0x404 | 0x444
        | 0x484 | 0x4c4 | 0x504 | 0x00a | 0x04a | 0x40a | 0x44a | 0x00c | 0x04c | 0x08c | 0x10c
        | 0x14c | 0x18c | 0x40c | 0x44c | 0x004 | 0x044 | 0x084 | 0x104 | 0x144 | 0x184 | 0x1c4
        | 0x204 | 0x244 | 0x284 | 0x2c4 | 0x304 | 0x344 | 0x384 => {
            if !vec_has_vmx(opts) {
                pack_err(Error::Unsupported)
            } else {
                ok_head(BASE | k, Flow::Next, true, 3)
            }
        }
        0x0c0 | 0x100 | 0x4c0 | 0x500 | 0x544 | 0x584 | 0x684 | 0x5c4 | 0x6c4 | 0x0c4 | 0x3c4
        | 0x089 => {
            if !vec_has_p8(opts) {
                pack_err(Error::Unsupported)
            } else {
                ok_head(BASE | k, Flow::Next, true, 3)
            }
        }
        0x30c | 0x34c | 0x38c => {
            if !vec_has_vmx(opts) {
                pack_err(Error::Unsupported)
            } else if w0 & 0x0000_f800 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(BASE | k, Flow::Next, true, 2)
            }
        }
        0x20c | 0x24c | 0x28c => {
            let bad = match k {
                0x20c => 0x0010_0000,
                0x24c => 0x0018_0000,
                _ => 0x001c_0000,
            };
            if !vec_has_vmx(opts) {
                pack_err(Error::Unsupported)
            } else if w0 & bad != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(BASE | k, Flow::Next, true, 3)
            }
        }
        _ => head_from_decode_packed(mode, opts, 0, w0, 0, 4),
    }
}

#[inline(always)]
fn recognize_op60_packed(mode: u32, opts: u64, w0: u32) -> u64 {
    let k = w0 & 2047;
    const BASE: u32 = 60 << 26;
    if k & 0x30 == 0x30 {
        return if !vec_has_vsx(opts) {
            pack_err(Error::Unsupported)
        } else {
            ok_head(BASE | 0x30, Flow::Next, true, 4)
        };
    }
    let c = k & 0x4f8;
    if c == 0x10 || c == 0x50 {
        return if !vec_has_vsx(opts) {
            pack_err(Error::Unsupported)
        } else {
            ok_head(BASE | c, Flow::Next, true, 4)
        };
    }
    if k & 0x38 == 8 {
        let code = k & !7;
        let ok = if code & 0x300 == 0 {
            vec_has_p8(opts)
        } else {
            vec_has_vsx(opts)
        };
        return if !ok {
            pack_err(Error::Unsupported)
        } else {
            ok_head(BASE | code, Flow::Next, true, 3)
        };
    }
    if k & 0x20 == 0 && !matches!(k & !7, 0x290 | 0x2d0) {
        let code = k & !7;
        let ok = match code {
            0x100 | 0x140 | 0x180 | 0x1c0 | 0x200 | 0x240 | 0x280 | 0x2c0 | 0x300 | 0x340
            | 0x380 | 0x3c0 | 0x500 | 0x540 | 0x580 | 0x600 | 0x640 | 0x680 | 0x700 | 0x740
            | 0x780 | 0x090 | 0x190 | 0x410 | 0x450 | 0x490 | 0x4d0 | 0x510 => vec_has_vsx(opts),
            0x000 | 0x040 | 0x080 | 0x0c0 | 0x550 | 0x590 | 0x5d0 => vec_has_p8(opts),
            _ => return head_from_decode_packed(mode, opts, 0, w0, 0, 4),
        };
        return if !ok {
            pack_err(Error::Unsupported)
        } else {
            ok_head(BASE | code, Flow::Next, true, 3)
        };
    }
    if (k & !3) == 0x290 {
        return if !vec_has_vsx(opts) {
            pack_err(Error::Unsupported)
        } else if w0 & 0x001c_0004 != 0 {
            pack_err(Error::Invalid)
        } else {
            ok_head(BASE | 0x290, Flow::Next, true, 3)
        };
    }
    if (k & !1) == 0x2d0 && ((w0 >> 16) & 31) < 8 {
        return if !vec_has_p9(opts) {
            pack_err(Error::Unsupported)
        } else if w0 & 0x0018_0006 != 0 {
            pack_err(Error::Invalid)
        } else {
            ok_head(BASE | 0x2d0, Flow::Next, true, 2)
        };
    }
    head_from_decode_packed(mode, opts, 0, w0, 0, 4)
}

#[inline(always)]
fn recognize_fp_packed(mode: u32, opts: u64, op: u32, w0: u32) -> u64 {
    let xo = (w0 >> 1) & 1023;
    let xo5 = xo & 31;
    let rc = w0 & 1;
    if matches!(xo5, 2 | 3) || (op == 63 && matches!(xo5, 4 | 5)) {
        return head_from_decode_packed(mode, opts, 0, w0, 0, 4);
    }
    match xo5 {
        18 | 20 | 21 => {
            if w0 & 0x0000_07c0 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head((op << 26) | (xo5 << 1) | rc, Flow::Next, true, 3)
            }
        }
        25 => {
            if w0 & 0x0000_f800 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head((op << 26) | (xo5 << 1) | rc, Flow::Next, true, 3)
            }
        }
        22 | 24 | 26 => {
            if w0 & 0x001f_07c0 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head((op << 26) | (xo5 << 1) | rc, Flow::Next, true, 2)
            }
        }
        28..=31 => ok_head((op << 26) | (xo5 << 1) | rc, Flow::Next, true, 4),
        23 if op == 63 => ok_head((63 << 26) | (23 << 1) | rc, Flow::Next, true, 4),
        _ if op == 63 => match xo {
            0 | 32 => {
                if w0 & 0x0060_0001 != 0 {
                    pack_err(Error::Invalid)
                } else {
                    ok_head((63 << 26) | (xo << 1), Flow::Next, true, 3)
                }
            }
            8 => ok_head((63 << 26) | (8 << 1) | rc, Flow::Next, true, 3),
            12 | 14 | 15 | 40 | 72 | 136 | 142 | 143 | 264 | 392 | 424 | 456 | 488 | 814 | 815
            | 846 | 942 | 943 | 974 => {
                if w0 & 0x001f_0000 != 0 {
                    pack_err(Error::Invalid)
                } else {
                    ok_head((63 << 26) | (xo << 1) | rc, Flow::Next, true, 2)
                }
            }
            _ => head_from_decode_packed(mode, opts, 0, w0, 0, 4),
        },
        _ => match xo {
            846 | 974 => {
                if w0 & 0x001f_0000 != 0 {
                    pack_err(Error::Invalid)
                } else {
                    ok_head((59 << 26) | (xo << 1) | rc, Flow::Next, true, 2)
                }
            }
            _ => head_from_decode_packed(mode, opts, 0, w0, 0, 4),
        },
    }
}

#[inline(always)]
pub(crate) fn recognize_classic_4b_mode_opts(mode: u32, opts: u64, w0: u32) -> u64 {
    let op = w0 >> 26;
    let wide = mode == 64;
    let t = (w0 >> 21) & 31;
    let a = (w0 >> 16) & 31;
    match op {
        7 | 8 | 12..=15 | 24..=29 => ok_head(op << 26, Flow::Next, true, 3),
        20 | 21 | 23 => ok_head((op << 26) | (w0 & 1), Flow::Next, true, 5),
        10 | 11 => {
            if t & 2 == 0 && (t & 1 == 0 || wide) {
                ok_head((op << 26) | ((t & 1) << 21), Flow::Next, true, 3)
            } else {
                pack_err(Error::Unsupported)
            }
        }
        16 => {
            let code = w0 & 0xfc00_0003;
            ok_head(code, classic::branch_flow(code, w0), true, 3)
        }
        18 => ok_head(
            w0 & 0xfc00_0003,
            if w0 & 1 != 0 {
                Flow::Call
            } else {
                Flow::Branch
            },
            true,
            1,
        ),
        19 => {
            if (w0 & 0xe3fe) == 0x20 {
                if w0 & 0x400 != 0 && t & 4 == 0 {
                    return pack_err(Error::Invalid);
                }
                let code = w0 & 0xfc00_07ff;
                return ok_head(code, classic::branch_flow(code, w0), true, 3);
            }
            if w0 == 0x4c00_012c {
                return ok_head(0x4c00_012c, Flow::Next, true, 0);
            }
            if w0 & 62 == 4 {
                return if !vec_has_p9(opts) {
                    pack_err(Error::Unsupported)
                } else {
                    ok_head(0x4c00_0004, Flow::Next, true, 2)
                };
            }
            match w0 {
                0x4c00_0024 | 0x4c00_0224 => {
                    return if !wide {
                        pack_err(Error::Unsupported)
                    } else {
                        ok_head(w0, Flow::Return, true, 0)
                    };
                }
                0x4c00_00a4 | 0x4c00_0264 => {
                    return if !vec_has_p9(opts) {
                        pack_err(Error::Unsupported)
                    } else {
                        ok_head(w0, Flow::Return, true, 0)
                    };
                }
                0x4c00_02e4 => {
                    return if !vec_has_p9(opts) {
                        pack_err(Error::Unsupported)
                    } else {
                        ok_head(w0, Flow::Stop, true, 0)
                    };
                }
                _ => {}
            }
            let xo = (w0 >> 1) & 1023;
            match xo {
                0 => {
                    if w0 & 0x0063_ffff != 0 {
                        pack_err(Error::Invalid)
                    } else {
                        ok_head(19 << 26, Flow::Next, true, 2)
                    }
                }
                33 | 129 | 193 | 225 | 257 | 289 | 417 | 449 => {
                    if w0 & 1 != 0 {
                        pack_err(Error::Invalid)
                    } else {
                        ok_head((19 << 26) | (xo << 1), Flow::Next, true, 3)
                    }
                }
                _ => head_from_decode_packed(mode, opts, 0, w0, 0, 4),
            }
        }
        30 => {
            if !wide {
                return pack_err(Error::Unsupported);
            }
            let key = if w0 & 16 == 0 { w0 & 28 } else { w0 & 30 };
            if key <= 18 {
                ok_head((30 << 26) | key | (w0 & 1), Flow::Next, true, 4)
            } else {
                pack_err(Error::Unsupported)
            }
        }
        31 => recognize_op31_packed(mode, opts, w0),
        32..=45 => {
            let load = op & 4 == 0;
            let update = op & 1 != 0;
            if update && (a == 0 || (load && t == a)) {
                pack_err(Error::Invalid)
            } else {
                ok_head(op << 26, Flow::Next, true, 2)
            }
        }
        48..=55 => {
            if (op & 1 != 0) && a == 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(op << 26, Flow::Next, true, 2)
            }
        }
        56 => {
            if !wide {
                pack_err(Error::Unsupported)
            } else if w0 & 15 != 0 {
                pack_err(Error::Invalid)
            } else if let Err(e) = integer::pair_ok(w0, true, false) {
                pack_err(e)
            } else {
                ok_head(56 << 26, Flow::Next, true, 2)
            }
        }
        58 | 62 => {
            if !wide {
                return pack_err(Error::Unsupported);
            }
            match (op, w0 & 3) {
                (58, 0 | 2) | (62, 0) => ok_head((op << 26) | (w0 & 3), Flow::Next, true, 2),
                (58, 1) => {
                    if a == 0 || t == a {
                        pack_err(Error::Invalid)
                    } else {
                        ok_head((58 << 26) | 1, Flow::Next, true, 2)
                    }
                }
                (62, 1) => {
                    if a == 0 {
                        pack_err(Error::Invalid)
                    } else {
                        ok_head((62 << 26) | 1, Flow::Next, true, 2)
                    }
                }
                (62, 2) => {
                    if let Err(e) = integer::pair_ok(w0, false, false) {
                        pack_err(e)
                    } else {
                        ok_head((62 << 26) | 2, Flow::Next, true, 2)
                    }
                }
                _ => pack_err(Error::Unsupported),
            }
        }
        57 | 61 => {
            if w0 & 2 != 0 {
                if !vec_has_p9(opts) {
                    pack_err(Error::Unsupported)
                } else {
                    ok_head((op << 26) | (w0 & 3), Flow::Next, true, 2)
                }
            } else if op == 61 && (w0 & 3) == 1 {
                if !vec_has_p9(opts) {
                    pack_err(Error::Unsupported)
                } else {
                    ok_head((61 << 26) | (w0 & 7), Flow::Next, true, 2)
                }
            } else if w0 & 3 != 0 {
                pack_err(Error::Unsupported)
            } else if t & 1 != 0 {
                pack_err(Error::Invalid)
            } else {
                ok_head(op << 26, Flow::Next, true, 2)
            }
        }
        4 => recognize_op4_packed(mode, opts, w0),
        5 | 6 if opts & VMX128 != 0 => {
            if let Some(packed) = vmx128::recognize_packed(w0) {
                packed
            } else {
                pack_err(Error::Unsupported)
            }
        }
        59 | 63 => recognize_fp_packed(mode, opts, op, w0),
        60 => recognize_op60_packed(mode, opts, w0),
        _ => head_from_decode_packed(mode, opts, 0, w0, 0, 4),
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
        || (!i.mnemonic.is_empty() && decoded.mnemonic != i.mnemonic)
        || decoded.operands != i.operands
        || decoded.modifiers != i.modifiers
    {
        return Err(Error::Operand);
    }
    if !decoded.available {
        return Err(Error::Profile);
    }
    Ok(decoded)
}
mod fast;
pub(crate) use fast::{classic_unavail_mask, recognize_classic_4b_fast};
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
