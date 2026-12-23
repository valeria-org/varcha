//! Direct stack-buffered formatter for common A32, Thumb-16, and wide T32
//! instructions under default options and empty predicate state.
//! Produces byte-for-byte identical output to `render32` without constructing
//! the 304-byte `Instruction` record or running `Printer`.
use super::{COND, out};
use crate::*;
use core::fmt::{Result as Fmt, Write};

const CAP: usize = 64;

/// 4-byte padded register spellings paired with their byte lengths.
const GPR32_PACKED: [([u8; 4], u8); 16] = [
    (*b"r0  ", 2),
    (*b"r1  ", 2),
    (*b"r2  ", 2),
    (*b"r3  ", 2),
    (*b"r4  ", 2),
    (*b"r5  ", 2),
    (*b"r6  ", 2),
    (*b"r7  ", 2),
    (*b"r8  ", 2),
    (*b"r9  ", 2),
    (*b"r10 ", 3),
    (*b"r11 ", 3),
    (*b"r12 ", 3),
    (*b"sp  ", 2),
    (*b"lr  ", 2),
    (*b"pc  ", 2),
];

#[repr(C, align(16))]
struct Block([u8; CAP]);

struct Buf {
    data: Block,
    len: usize,
}

impl Buf {
    #[inline(always)]
    fn new() -> Self {
        Self {
            data: Block([0; CAP]),
            len: 0,
        }
    }

    #[inline(always)]
    fn byte(&mut self, b: u8) -> bool {
        let at = self.len;
        if let Some(dst) = self.data.0.get_mut(at) {
            *dst = b;
            self.len = at + 1;
            true
        } else {
            false
        }
    }

    #[inline]
    fn put(&mut self, s: &str) -> bool {
        let src = s.as_bytes();
        let n = src.len();
        let at = self.len;
        let end = at + n;
        let Some(dst) = self.data.0.get_mut(at..end) else {
            return false;
        };
        dst.copy_from_slice(src);
        self.len = end;
        true
    }

    #[inline(always)]
    fn reg(&mut self, r: u32) -> bool {
        let at = self.len;
        let Some(dst) = self.data.0.get_mut(at..at + 4) else {
            return false;
        };
        let (bytes, n) = GPR32_PACKED[(r & 15) as usize];
        dst.copy_from_slice(&bytes);
        self.len = at + usize::from(n);
        true
    }

    #[inline(always)]
    fn freg(&mut self, bank: u8, n: u32) -> bool {
        let at = self.len;
        let Some(dst) = self.data.0.get_mut(at..at + 3) else {
            return false;
        };
        dst[0] = bank;
        let d = out::SMALL[(n & 31) as usize];
        let wide = usize::from(n >= 10);
        dst[1] = d[1 - wide];
        dst[2] = d[1];
        self.len = at + 2 + wide;
        true
    }

    #[inline(always)]
    fn dec(&mut self, n: u32) -> bool {
        if n < 100 {
            let at = self.len;
            let Some(dst) = self.data.0.get_mut(at..at + 2) else {
                return false;
            };
            let d = out::SMALL[n as usize];
            let wide = usize::from(n >= 10);
            dst[0] = d[1 - wide];
            dst[1] = d[1];
            self.len = at + 1 + wide;
            return true;
        }
        self.dec_large(n)
    }

    #[inline(never)]
    fn dec_large(&mut self, n: u32) -> bool {
        let mut tmp = [0u8; 10];
        let mut at = tmp.len();
        let mut v = n;
        while v != 0 {
            at -= 1;
            tmp[at] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        let digits = &tmp[at..];
        let end = self.len + digits.len();
        let Some(dst) = self.data.0.get_mut(self.len..end) else {
            return false;
        };
        dst.copy_from_slice(digits);
        self.len = end;
        true
    }

    #[inline]
    fn signed(&mut self, n: i32) -> bool {
        if n < 0 && !self.byte(b'-') {
            return false;
        }
        self.dec(n.unsigned_abs())
    }

    #[inline(never)]
    fn hex32(&mut self, n: u32) -> bool {
        let count = (35 - (n | 1).leading_zeros() as usize) / 4;
        let at = self.len;
        let Some(dst) = self.data.0.get_mut(at..at + 2 + count) else {
            return false;
        };
        dst[0] = b'0';
        dst[1] = b'x';
        let mut v = n;
        for d in dst[2..].iter_mut().rev() {
            *d = b"0123456789abcdef"[(v & 15) as usize];
            v >>= 4;
        }
        self.len = at + 2 + count;
        true
    }

    #[inline]
    fn mnem(&mut self, name: &str, cc: u32, suffix: &str) -> bool {
        self.put(name)
            && (cc >= 14 || self.put(COND[cc as usize]))
            && (suffix.is_empty() || self.put(suffix))
    }

    #[inline(never)]
    fn reg_list(&mut self, mut mask: u32) -> bool {
        if !self.byte(b'{') {
            return false;
        }
        let mut first = true;
        while mask != 0 {
            if !first && !self.put(", ") {
                return false;
            }
            let r = mask.trailing_zeros();
            mask &= mask - 1;
            if !self.reg(r) {
                return false;
            }
            first = false;
        }
        self.byte(b'}')
    }

    #[inline]
    fn shift(&mut self, kind: u32, raw_amt: u32) -> bool {
        if kind == 3 && raw_amt == 0 {
            return self.put(", rrx");
        }
        let amt = if raw_amt == 0 && (kind == 1 || kind == 2) {
            32
        } else {
            raw_amt
        };
        let sname = [", lsl #", ", lsr #", ", asr #", ", ror #"][(kind & 3) as usize];
        self.put(sname) && self.dec(amt)
    }

    #[inline(always)]
    fn flush(&self, out: &mut dyn Write) -> Option<Fmt> {
        let len = self.len;
        let window = if len <= 32 { 32 } else { CAP };
        let s = core::str::from_utf8(&self.data.0[..window])
            .ok()
            .and_then(|block| block.get(..len))?;
        Some(out.write_str(s))
    }
}

#[inline]
pub(super) fn try_format(inst: &Inst, profile: Profile, out: &mut dyn Write) -> Option<Fmt> {
    let mut b = Buf::new();
    let w = inst.word();
    let code = inst.code();
    let mods = inst.modifiers();
    let ip = inst.ip() as u32;
    let ok = if profile.mode == 32 {
        fmt_a32(&mut b, w, code, mods, ip)
    } else if inst.len() == 2 {
        fmt_t16(&mut b, w, code, mods, ip)
    } else {
        fmt_t32(&mut b, w, code, ip)
    };
    if ok { b.flush(out) } else { None }
}

const BARRIER_OPTS: [&str; 16] = [
    "", "oshld", "oshst", "osh", "", "nshld", "nshst", "nsh", "", "ishld", "ishst", "ish", "",
    "ld", "st", "sy",
];

#[inline]
fn fmt_barrier(b: &mut Buf, w: u32, name: &str) -> bool {
    let opt = w & 15;
    if name == "dsb" {
        if opt == 0 {
            return b.put("ssbb");
        }
        if opt == 4 {
            return b.put("pssbb");
        }
    }
    if name == "isb" && opt == 15 {
        return b.put("isb");
    }
    if !b.put(name) || !b.byte(b' ') {
        return false;
    }
    let opt_name = if name == "isb" {
        ""
    } else {
        BARRIER_OPTS[opt as usize]
    };
    if opt_name.is_empty() {
        b.byte(b'#') && b.dec(opt)
    } else {
        b.put(opt_name)
    }
}

#[inline]
fn fmt_vfp(b: &mut Buf, mode: u32, w: u32, code: u32, cc: u32) -> bool {
    let ew = if mode == 32 { code | 0xe000_0000 } else { code };
    let cp = ew >> 8 & 15;
    if cp != 10 && cp != 11 {
        return false;
    }
    let f64 = cp == 11;
    let bank = if f64 { b'd' } else { b's' };
    let prec = if f64 { ".f64" } else { ".f32" };
    let vreg = |at: u32, top: u32| {
        if f64 {
            (w >> top & 1) << 4 | (w >> at & 15)
        } else {
            (w >> at & 15) << 1 | (w >> top & 1)
        }
    };
    if ew & 0xffe0_0e00 == 0xed00_0a00 {
        let load = ew & 0x0010_0000 != 0;
        let abs = (w & 255) * 4;
        let neg = w & 0x0080_0000 == 0;
        return b.mnem(if load { "vldr" } else { "vstr" }, cc, "")
            && b.byte(b' ')
            && b.freg(bank, vreg(12, 22))
            && b.put(", [")
            && b.reg(w >> 16 & 15)
            && (abs == 0 && !neg || (b.put(", #") && (!neg || b.byte(b'-')) && b.dec(abs)))
            && b.byte(b']');
    }
    if ew >> 24 == 0xee {
        if ew & 16 == 0 {
            let three_name = match ew & !0xf00 {
                0xee00_0000 => "vmla",
                0xee00_0040 => "vmls",
                0xee20_0000 => "vmul",
                0xee20_0040 => "vnmul",
                0xee30_0000 => "vadd",
                0xee30_0040 => "vsub",
                0xee80_0000 => "vdiv",
                _ => "",
            };
            if !three_name.is_empty() {
                return b.mnem(three_name, cc, prec)
                    && b.byte(b' ')
                    && b.freg(bank, vreg(12, 22))
                    && b.put(", ")
                    && b.freg(bank, vreg(16, 7))
                    && b.put(", ")
                    && b.freg(bank, vreg(0, 5));
            }
            return match ew & !0xf00 {
                0xeeb0_0040 => {
                    b.mnem("vmov", cc, prec)
                        && b.byte(b' ')
                        && b.freg(bank, vreg(12, 22))
                        && b.put(", ")
                        && b.freg(bank, vreg(0, 5))
                }
                0xeeb4_0040 | 0xeeb4_00c0 => {
                    b.mnem(if ew & 0x80 != 0 { "vcmpe" } else { "vcmp" }, cc, prec)
                        && b.byte(b' ')
                        && b.freg(bank, vreg(12, 22))
                        && b.put(", ")
                        && b.freg(bank, vreg(0, 5))
                }
                0xeeb5_0040 | 0xeeb5_00c0 => {
                    b.mnem(if ew & 0x80 != 0 { "vcmpe" } else { "vcmp" }, cc, prec)
                        && b.byte(b' ')
                        && b.freg(bank, vreg(12, 22))
                        && b.put(", #0")
                }
                _ => false,
            };
        }
        if !f64 {
            let rt = w >> 12 & 15;
            return match ew {
                0xeef1_0a10 => {
                    b.mnem("vmrs", cc, "")
                        && b.byte(b' ')
                        && (if rt == 15 {
                            b.put("apsr_nzcv")
                        } else {
                            b.reg(rt)
                        })
                        && b.put(", fpscr")
                }
                0xeee1_0a10 => b.mnem("vmsr", cc, "") && b.put(" fpscr, ") && b.reg(rt),
                0xee10_0a10 => {
                    b.mnem("vmov", cc, "")
                        && b.byte(b' ')
                        && b.reg(rt)
                        && b.put(", ")
                        && b.freg(b's', vreg(16, 7))
                }
                0xee00_0a10 => {
                    b.mnem("vmov", cc, "")
                        && b.byte(b' ')
                        && b.freg(b's', vreg(16, 7))
                        && b.put(", ")
                        && b.reg(rt)
                }
                _ => false,
            };
        }
    }
    false
}

#[inline(never)]
fn fmt_a32(b: &mut Buf, w: u32, code: u32, mods: u64, ip: u32) -> bool {
    let pc = ip.wrapping_add(8);
    if w >> 28 == 15 {
        return match code {
            0xf57f_f050 => fmt_barrier(b, w, "dmb"),
            0xf57f_f040 => fmt_barrier(b, w, "dsb"),
            0xf57f_f060 => fmt_barrier(b, w, "isb"),
            0xf57f_f01f => b.put("clrex"),
            0xfa00_0000 => {
                let target = pc
                    .wrapping_add((sign(w, 24) * 4) as u32)
                    .wrapping_add((w >> 23) & 2);
                b.put("blx ") && b.hex32(target)
            }
            _ => false,
        };
    }
    let cc = if mods & PRED != 0 {
        (mods & 15) as u32
    } else {
        14
    };
    match (code >> 26) & 3 {
        0 => {
            if code & 0x0ff0_0000 == 0x0300_0000 || code & 0x0ff0_0000 == 0x0340_0000 {
                let imm16 = (w >> 16 & 15) << 12 | (w & 4095);
                return b.mnem(if code == 0x0300_0000 { "movw" } else { "movt" }, cc, "")
                    && b.byte(b' ')
                    && b.reg(w >> 12 & 15)
                    && b.put(", #")
                    && b.dec(imm16);
            }
            if code & 0x0fff_fff0 == 0x0320_f000 && (code & 15) <= 5 {
                let name = ["nop", "yield", "wfe", "wfi", "sev", "sevl"][(code & 7) as usize];
                return b.mnem(name, cc, "");
            }
            if code == 0x028f_0000 {
                let op = w >> 21 & 15;
                if op != 2 && op != 4 {
                    return false;
                }
                let val = (w & 255).rotate_right((w >> 8 & 15) * 2);
                let neg = op == 2;
                if val >= 0x8000_0000 || (neg && val == 0) {
                    return false;
                }
                let target = if neg {
                    pc.wrapping_sub(val)
                } else {
                    pc.wrapping_add(val)
                };
                return b.mnem("adr", cc, "")
                    && b.byte(b' ')
                    && b.reg(w >> 12 & 15)
                    && b.put(", ")
                    && b.hex32(target);
            }
            if code == 0x012f_ff10 || code == 0x012f_ff30 {
                return b.mnem(if code & 0x20 != 0 { "blx" } else { "bx" }, cc, "")
                    && b.byte(b' ')
                    && b.reg(w & 15);
            }
            if code == 0x016f_0f10 {
                return b.mnem("clz", cc, "")
                    && b.byte(b' ')
                    && b.reg(w >> 12 & 15)
                    && b.put(", ")
                    && b.reg(w & 15);
            }
            if code & 0x0f00_00f0 == 0x0000_0090 {
                let op = (code >> 20 & 15) as usize;
                let name = [
                    "mul", "muls", "mla", "mlas", "umaal", "", "mls", "", "umull", "umulls",
                    "umlal", "umlals", "smull", "smulls", "smlal", "smlals",
                ][op];
                if name.is_empty() {
                    return false;
                }
                let n = w >> 16 & 15;
                let d = w >> 12 & 15;
                let s = w >> 8 & 15;
                let m = w & 15;
                return match op {
                    0 | 1 => {
                        b.mnem(name, cc, "")
                            && b.byte(b' ')
                            && b.reg(n)
                            && b.put(", ")
                            && b.reg(m)
                            && b.put(", ")
                            && b.reg(s)
                    }
                    2 | 3 | 6 => {
                        b.mnem(name, cc, "")
                            && b.byte(b' ')
                            && b.reg(n)
                            && b.put(", ")
                            && b.reg(m)
                            && b.put(", ")
                            && b.reg(s)
                            && b.put(", ")
                            && b.reg(d)
                    }
                    _ => {
                        b.mnem(name, cc, "")
                            && b.byte(b' ')
                            && b.reg(d)
                            && b.put(", ")
                            && b.reg(n)
                            && b.put(", ")
                            && b.reg(m)
                            && b.put(", ")
                            && b.reg(s)
                    }
                };
            }
            if code & 0x0e00_0090 == 0x0000_0090 && code & 0x60 != 0 && code & 0x000f_ff00 == 0 {
                let pre = w >> 24 & 1 != 0;
                let add = w >> 23 & 1 != 0;
                let indexed = w >> 22 & 1 == 0;
                let wb = w >> 21 & 1 != 0;
                if !pre && wb {
                    return false;
                }
                let l = w >> 20 & 1 != 0;
                let sh = w >> 5 & 3;
                let (name, pair) = match (sh, l) {
                    (1, false) => ("strh", false),
                    (1, true) => ("ldrh", false),
                    (2, true) => ("ldrsb", false),
                    (3, true) => ("ldrsh", false),
                    (2, false) => ("ldrd", true),
                    (3, false) => ("strd", true),
                    _ => return false,
                };
                let n = w >> 16 & 15;
                let d = w >> 12 & 15;
                let m = w & 15;
                if !b.mnem(name, cc, "") || !b.byte(b' ') || !b.reg(d) {
                    return false;
                }
                if pair && (!b.put(", ") || !b.reg(d + 1)) {
                    return false;
                }
                if !b.put(", ") {
                    return false;
                }
                if !indexed && n == 15 {
                    let abs = (w >> 4 & 240) | m;
                    let off = abs as i32 * if add { 1 } else { -1 };
                    return b.hex32(pc.wrapping_add_signed(off));
                }
                if !b.byte(b'[') || !b.reg(n) {
                    return false;
                }
                if indexed {
                    if !pre && !b.byte(b']') {
                        return false;
                    }
                    if !b.put(", ") || (!add && !b.byte(b'-')) || !b.reg(m) {
                        return false;
                    }
                    return !pre || (b.byte(b']') && (!wb || b.byte(b'!')));
                }
                let abs = (w >> 4 & 240) | m;
                let off = abs as i32 * if add { 1 } else { -1 };
                let post = !pre;
                let wb_eff = post || wb;
                if (post || off != 0 || wb_eff)
                    && (!b.put(if post { "], #" } else { ", #" }) || !b.signed(off))
                {
                    return false;
                }
                return post || (b.byte(b']') && (!wb_eff || b.byte(b'!')));
            }
            if code & 0x000f_ffff != 0 {
                return false;
            }
            let is_imm = code & 0x0200_0000 != 0;
            if !is_imm && w & 16 != 0 {
                return false;
            }
            let op = (code >> 21 & 15) as usize;
            let s = code & 0x0010_0000 != 0;
            let test = (8..=11).contains(&op);
            let mov = op == 13 || op == 15;
            if test && !s {
                return false;
            }
            let d = w >> 12 & 15;
            let n = w >> 16 & 15;
            if !is_imm && op == 13 && (w & 0xfe0) != 0 {
                let kind = w >> 5 & 3;
                let raw_amt = w >> 7 & 31;
                if kind == 3 && raw_amt == 0 {
                    let sname = if s { "rrxs" } else { "rrx" };
                    return b.mnem(sname, cc, "")
                        && b.byte(b' ')
                        && b.reg(d)
                        && b.put(", ")
                        && b.reg(w & 15);
                }
                let sname = if s {
                    ["lsls", "lsrs", "asrs", "rors"]
                } else {
                    ["lsl", "lsr", "asr", "ror"]
                }[kind as usize];
                let amt = if raw_amt == 0 && (kind == 1 || kind == 2) {
                    32
                } else {
                    raw_amt
                };
                return b.mnem(sname, cc, "")
                    && b.byte(b' ')
                    && b.reg(d)
                    && b.put(", ")
                    && b.reg(w & 15)
                    && b.put(", #")
                    && b.dec(amt);
            }
            let name = if s && !test {
                [
                    "ands", "eors", "subs", "rsbs", "adds", "adcs", "sbcs", "rscs", "", "", "", "",
                    "orrs", "movs", "bics", "mvns",
                ][op]
            } else {
                [
                    "and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp",
                    "cmn", "orr", "mov", "bic", "mvn",
                ][op]
            };
            if !b.mnem(name, cc, "") || !b.byte(b' ') {
                return false;
            }
            if test {
                if !b.reg(n) {
                    return false;
                }
            } else if mov {
                if !b.reg(d) {
                    return false;
                }
            } else if !b.reg(d) || !b.put(", ") || !b.reg(n) {
                return false;
            }
            if !b.put(", ") {
                return false;
            }
            if is_imm {
                let val = (w & 255).rotate_right((w >> 8 & 15) * 2);
                b.byte(b'#') && b.dec(val)
            } else {
                b.reg(w & 15) && (w & 0xfe0 == 0 || b.shift(w >> 5 & 3, w >> 7 & 31))
            }
        }
        1 => {
            if w & 0x0200_0010 == 0x0200_0010 {
                let d = w >> 12 & 15;
                let m = w & 15;
                return match code {
                    0x06bf_0f30 => {
                        b.mnem("rev", cc, "") && b.byte(b' ') && b.reg(d) && b.put(", ") && b.reg(m)
                    }
                    0x06bf_0fb0 => {
                        b.mnem("rev16", cc, "")
                            && b.byte(b' ')
                            && b.reg(d)
                            && b.put(", ")
                            && b.reg(m)
                    }
                    0x06ff_0f30 => {
                        b.mnem("rbit", cc, "")
                            && b.byte(b' ')
                            && b.reg(d)
                            && b.put(", ")
                            && b.reg(m)
                    }
                    0x06ff_0fb0 => {
                        b.mnem("revsh", cc, "")
                            && b.byte(b' ')
                            && b.reg(d)
                            && b.put(", ")
                            && b.reg(m)
                    }
                    0x06ef_0070 | 0x06ff_0070 | 0x06af_0070 | 0x06bf_0070 => {
                        let name = match code {
                            0x06ef_0070 => "uxtb",
                            0x06ff_0070 => "uxth",
                            0x06af_0070 => "sxtb",
                            _ => "sxth",
                        };
                        let rot = (w >> 10 & 3) * 8;
                        b.mnem(name, cc, "")
                            && b.byte(b' ')
                            && b.reg(d)
                            && b.put(", ")
                            && b.reg(m)
                            && (rot == 0 || (b.put(", ror #") && b.dec(rot)))
                    }
                    0x07e0_0050 | 0x07a0_0050 => {
                        let name = if code == 0x07e0_0050 { "ubfx" } else { "sbfx" };
                        b.mnem(name, cc, "")
                            && b.byte(b' ')
                            && b.reg(d)
                            && b.put(", ")
                            && b.reg(m)
                            && b.put(", #")
                            && b.dec(w >> 7 & 31)
                            && b.put(", #")
                            && b.dec((w >> 16 & 31) + 1)
                    }
                    0x07c0_0010 => {
                        let lsb = w >> 7 & 31;
                        let width = (w >> 16 & 31) + 1 - lsb;
                        b.mnem("bfi", cc, "")
                            && b.byte(b' ')
                            && b.reg(d)
                            && b.put(", ")
                            && b.reg(m)
                            && b.put(", #")
                            && b.dec(lsb)
                            && b.put(", #")
                            && b.dec(width)
                    }
                    0x07c0_001f => {
                        let lsb = w >> 7 & 31;
                        let width = (w >> 16 & 31) + 1 - lsb;
                        b.mnem("bfc", cc, "")
                            && b.byte(b' ')
                            && b.reg(d)
                            && b.put(", #")
                            && b.dec(lsb)
                            && b.put(", #")
                            && b.dec(width)
                    }
                    _ => false,
                };
            }
            if code & 0x000f_ffff != 0 {
                return false;
            }
            let pre = w >> 24 & 1 != 0;
            let add = w >> 23 & 1 != 0;
            let byte = w >> 22 & 1 != 0;
            let wb = w >> 21 & 1 != 0;
            let load = w >> 20 & 1 != 0;
            let indexed = w >> 25 & 1 != 0;
            let n = w >> 16 & 15;
            let d = w >> 12 & 15;
            let m = w & 15;
            if n == 13 && !byte && !indexed && (w & 4095) == 4 {
                if code == 0x0520_0000 && !add {
                    return b.mnem("push", cc, "") && b.put(" {") && b.reg(d) && b.byte(b'}');
                }
                if code == 0x0410_0000 && add {
                    return b.mnem("pop", cc, "") && b.put(" {") && b.reg(d) && b.byte(b'}');
                }
            }
            let name = match (byte, load, !pre && wb) {
                (false, false, false) => "str",
                (false, true, false) => "ldr",
                (true, false, false) => "strb",
                (true, true, false) => "ldrb",
                (false, false, true) => "strt",
                (false, true, true) => "ldrt",
                (true, false, true) => "strbt",
                (true, true, true) => "ldrbt",
            };
            if !b.mnem(name, cc, "") || !b.byte(b' ') || !b.reg(d) || !b.put(", ") {
                return false;
            }
            if !indexed && n == 15 {
                let off = (w & 4095) as i32 * if add { 1 } else { -1 };
                return b.hex32(pc.wrapping_add_signed(off));
            }
            if !b.byte(b'[') || !b.reg(n) {
                return false;
            }
            if indexed {
                if !pre && !b.byte(b']') {
                    return false;
                }
                if !b.put(", ") || (!add && !b.byte(b'-')) || !b.reg(m) {
                    return false;
                }
                if w & 0xfe0 != 0 && !b.shift(w >> 5 & 3, w >> 7 & 31) {
                    return false;
                }
                return !pre || (b.byte(b']') && (!wb || b.byte(b'!')));
            }
            let off = (w & 4095) as i32 * if add { 1 } else { -1 };
            let post = !pre;
            let wb_eff = post || wb;
            if (post || off != 0 || wb_eff)
                && (!b.put(if post { "], #" } else { ", #" }) || !b.signed(off))
            {
                return false;
            }
            post || (b.byte(b']') && (!wb_eff || b.byte(b'!')))
        }
        2 => {
            if code == 0x0a00_0000 || code == 0x0b00_0000 {
                let target = pc.wrapping_add((sign(w, 24) * 4) as u32);
                return b.mnem(if code == 0x0b00_0000 { "bl" } else { "b" }, cc, "")
                    && b.byte(b' ')
                    && b.hex32(target);
            }
            if code & 0x0000_ffff != 0 || mods & (USER_BANK | EXCEPTION_RETURN | BANKED_SP) != 0 {
                return false;
            }
            if w & 0x0040_0000 != 0 {
                return false;
            }
            let base = w >> 16 & 15;
            let list = w & 0xffff;
            let wb = w >> 21 & 1 != 0;
            let load = w >> 20 & 1 != 0;
            let addr = (w >> 23 & 3) as usize;
            let stack = base == 13 && wb && ((load && addr == 1) || (!load && addr == 2));
            if stack && list.count_ones() > 1 {
                return b.mnem(if load { "pop" } else { "push" }, cc, "")
                    && b.byte(b' ')
                    && b.reg_list(list);
            }
            let name = if stack {
                if load { "ldm" } else { "stmdb" }
            } else if load {
                ["ldmda", "ldm", "ldmdb", "ldmib"][addr]
            } else {
                ["stmda", "stm", "stmdb", "stmib"][addr]
            };
            b.mnem(name, cc, "")
                && b.byte(b' ')
                && b.reg(base)
                && (!wb || b.byte(b'!'))
                && b.put(", ")
                && b.reg_list(list)
        }
        _ => fmt_vfp(b, 32, w, code, cc),
    }
}

#[inline(never)]
fn fmt_t16(b: &mut Buf, w: u32, code: u32, mods: u64, ip: u32) -> bool {
    let pc = ip.wrapping_add(4);
    match code {
        0x0000 if w < 64 => b.put("movs ") && b.reg(w & 7) && b.put(", ") && b.reg(w >> 3 & 7),
        0x0000 | 0x0800 | 0x1000 => {
            let name = ["lsls ", "lsrs ", "asrs "][(code >> 11) as usize];
            let raw = w >> 6 & 31;
            let amt = if raw == 0 { 32 } else { raw };
            b.put(name)
                && b.reg(w & 7)
                && b.put(", ")
                && b.reg(w >> 3 & 7)
                && b.put(", #")
                && b.dec(amt)
        }
        0x1800 | 0x1a00 => {
            b.put(if code == 0x1a00 { "subs " } else { "adds " })
                && b.reg(w & 7)
                && b.put(", ")
                && b.reg(w >> 3 & 7)
                && b.put(", ")
                && b.reg(w >> 6 & 7)
        }
        0x1c00 | 0x1e00 => {
            b.put(if code == 0x1e00 { "subs " } else { "adds " })
                && b.reg(w & 7)
                && b.put(", ")
                && b.reg(w >> 3 & 7)
                && b.put(", #")
                && b.dec(w >> 6 & 7)
        }
        0x2000 | 0x2800 | 0x3000 | 0x3800 => {
            let name = ["movs ", "cmp ", "adds ", "subs "][(code >> 11 & 3) as usize];
            b.put(name) && b.reg(w >> 8 & 7) && b.put(", #") && b.dec(w & 255)
        }
        0x4000..=0x43c0 => {
            let op = (code >> 6 & 15) as usize;
            let name = [
                "ands ", "eors ", "lsls ", "lsrs ", "asrs ", "adcs ", "sbcs ", "rors ", "tst ",
                "rsbs ", "cmp ", "cmn ", "orrs ", "muls ", "bics ", "mvns ",
            ][op];
            if !b.put(name) || !b.reg(w & 7) || !b.put(", ") || !b.reg(w >> 3 & 7) {
                return false;
            }
            match op {
                9 => b.put(", #0"),
                13 => b.put(", ") && b.reg(w & 7),
                _ => true,
            }
        }
        0x4400 | 0x4500 => {
            let d = (w & 7) | (w >> 4 & 8);
            let m = w >> 3 & 15;
            if code == 0x4400 && m == 13 {
                b.put("add ") && b.reg(d) && b.put(", sp, ") && b.reg(d)
            } else {
                b.put(if code == 0x4500 { "cmp " } else { "add " })
                    && b.reg(d)
                    && b.put(", ")
                    && b.reg(m)
            }
        }
        0x4600 => {
            b.put("mov ") && b.reg((w & 7) | (w >> 4 & 8)) && b.put(", ") && b.reg(w >> 3 & 15)
        }
        0x4700 | 0x4780 => b.put(if code == 0x4780 { "blx " } else { "bx " }) && b.reg(w >> 3 & 15),
        0x4800 => {
            b.put("ldr ")
                && b.reg(w >> 8 & 7)
                && b.put(", ")
                && b.hex32((pc & !3).wrapping_add((w & 255) * 4))
        }
        0x5000..=0x5e00 => {
            let name = [
                "str ", "strh ", "strb ", "ldrsb ", "ldr ", "ldrh ", "ldrb ", "ldrsh ",
            ][(code >> 9 & 7) as usize];
            b.put(name)
                && b.reg(w & 7)
                && b.put(", [")
                && b.reg(w >> 3 & 7)
                && b.put(", ")
                && b.reg(w >> 6 & 7)
                && b.byte(b']')
        }
        0x6000..=0x8fff => {
            let idx = (code >> 11 & 7) as usize;
            let name = ["strh ", "ldrh ", "", "", "str ", "ldr ", "strb ", "ldrb "][idx];
            if name.is_empty() {
                return false;
            }
            let scale = if code >> 15 == 1 {
                1
            } else if code >> 12 == 6 {
                2
            } else {
                0
            };
            let disp = (w >> 6 & 31) << scale;
            b.put(name)
                && b.reg(w & 7)
                && b.put(", [")
                && b.reg(w >> 3 & 7)
                && (disp == 0 || (b.put(", #") && b.dec(disp)))
                && b.byte(b']')
        }
        0x9000 | 0x9800 => {
            let disp = (w & 255) * 4;
            b.put(if code == 0x9800 { "ldr " } else { "str " })
                && b.reg(w >> 8 & 7)
                && b.put(", [sp")
                && (disp == 0 || (b.put(", #") && b.dec(disp)))
                && b.byte(b']')
        }
        0xa000 => {
            b.put("adr ")
                && b.reg(w >> 8 & 7)
                && b.put(", ")
                && b.hex32((pc & !3).wrapping_add((w & 255) * 4))
        }
        0xa800 => b.put("add ") && b.reg(w >> 8 & 7) && b.put(", sp, #") && b.dec((w & 255) * 4),
        0xb000 | 0xb080 => {
            b.put(if code == 0xb080 {
                "sub sp, #"
            } else {
                "add sp, #"
            }) && b.dec((w & 127) * 4)
        }
        0xb100 | 0xb900 => {
            let off = (w >> 2 & 62) | (w >> 3 & 64);
            b.put(if code == 0xb900 { "cbnz " } else { "cbz " })
                && b.reg(w & 7)
                && b.put(", ")
                && b.hex32(pc.wrapping_add(off))
        }
        0xb200 | 0xb240 | 0xb280 | 0xb2c0 | 0xba00 | 0xba40 | 0xbac0 => {
            let name = [
                "sxth ", "sxtb ", "uxth ", "uxtb ", "rev ", "rev16 ", "", "revsh ",
            ][((code >> 9 & 4) | (code >> 6 & 3)) as usize];
            b.put(name) && b.reg(w & 7) && b.put(", ") && b.reg(w >> 3 & 7)
        }
        0xb400 | 0xbc00 => {
            let pop = code == 0xbc00;
            let list = (w & 255) | ((w & 256) << if pop { 7 } else { 6 });
            b.put(if pop { "pop " } else { "push " }) && b.reg_list(list)
        }
        0xbf00 | 0xbf10 | 0xbf20 | 0xbf30 | 0xbf40 | 0xbf50 => {
            let name = ["nop", "yield", "wfe", "wfi", "sev", "sevl"][(code >> 4 & 7) as usize];
            b.put(name)
        }
        0xbe00 => b.put("bkpt #") && b.dec(w & 255),
        0xdf00 => b.put("svc #") && b.dec(w & 255),
        0xde00 => b.put("udf #") && b.dec(w & 255),
        0xc000 | 0xc800 => {
            let load = code == 0xc800;
            let wb = mods & WRITEBACK != 0;
            b.put(if load { "ldm " } else { "stm " })
                && b.reg(w >> 8 & 7)
                && (!wb || b.byte(b'!'))
                && b.put(", ")
                && b.reg_list(w & 255)
        }
        0xd000 => {
            let target = pc.wrapping_add((sign(w, 8) * 2) as u32);
            b.byte(b'b') && b.put(COND[(w >> 8 & 15) as usize]) && b.byte(b' ') && b.hex32(target)
        }
        0xe000 => {
            let target = pc.wrapping_add((sign(w, 11) * 2) as u32);
            b.put("b ") && b.hex32(target)
        }
        _ => false,
    }
}

#[inline]
fn t32_expand_imm(bits: u32) -> u32 {
    let v = bits & 255;
    match bits >> 8 {
        0 => v,
        1 => v * 0x0001_0001,
        2 => v * 0x0100_0100,
        3 => v * 0x0101_0101,
        _ => (128 | (bits & 127)).rotate_right(bits >> 7),
    }
}

#[inline(never)]
fn fmt_t32(b: &mut Buf, w: u32, code: u32, ip: u32) -> bool {
    let pc = ip.wrapping_add(4);
    if matches!(w >> 24, 0xed | 0xee) {
        return fmt_vfp(b, 16, w, code, 14);
    }
    match code {
        0xf3bf_8f50 => return fmt_barrier(b, w, "dmb"),
        0xf3bf_8f40 => return fmt_barrier(b, w, "dsb"),
        0xf3bf_8f60 => return fmt_barrier(b, w, "isb"),
        0xf3bf_8f2f => return b.put("clrex"),
        0xf000_9000 | 0xf000_d000 | 0xf000_c000 => {
            let s = w >> 26 & 1;
            let i1 = 1 ^ s ^ (w >> 13 & 1);
            let i2 = 1 ^ s ^ (w >> 11 & 1);
            let imm = s << 24 | i1 << 23 | i2 << 22 | (w >> 16 & 1023) << 12 | (w & 2047) << 1;
            let base = if code == 0xf000_c000 { pc & !3 } else { pc };
            let name = match code {
                0xf000_c000 => "blx ",
                0xf000_d000 => "bl ",
                _ => "b.w ",
            };
            return b.put(name) && b.hex32(base.wrapping_add(sign(imm, 25) as u32));
        }
        0xf000_8000 => {
            let bits = (w >> 26 & 1) << 20
                | (w >> 11 & 1) << 19
                | (w >> 13 & 1) << 18
                | (w >> 16 & 63) << 12
                | (w & 2047) << 1;
            return b.byte(b'b')
                && b.put(COND[(w >> 22 & 15) as usize])
                && b.put(".w ")
                && b.hex32(pc.wrapping_add(sign(bits, 21) as u32));
        }
        0xfb00_f000 => {
            return b.put("mul ")
                && b.reg(w >> 8 & 15)
                && b.put(", ")
                && b.reg(w >> 16 & 15)
                && b.put(", ")
                && b.reg(w & 15);
        }
        0xfb00_0000 | 0xfb00_0010 => {
            return b.put(if code == 0xfb00_0010 { "mls " } else { "mla " })
                && b.reg(w >> 8 & 15)
                && b.put(", ")
                && b.reg(w >> 16 & 15)
                && b.put(", ")
                && b.reg(w & 15)
                && b.put(", ")
                && b.reg(w >> 12 & 15);
        }
        0xfba0_0000 | 0xfb80_0000 => {
            return b.put(if code == 0xfba0_0000 {
                "umull "
            } else {
                "smull "
            }) && b.reg(w >> 12 & 15)
                && b.put(", ")
                && b.reg(w >> 8 & 15)
                && b.put(", ")
                && b.reg(w >> 16 & 15)
                && b.put(", ")
                && b.reg(w & 15);
        }
        0xfab0_f080 | 0xfa90_f080 | 0xfa90_f090 | 0xfa90_f0a0 | 0xfa90_f0b0 => {
            let name = match code {
                0xfab0_f080 => "clz ",
                0xfa90_f080 => "rev.w ",
                0xfa90_f090 => "rev16.w ",
                0xfa90_f0a0 => "rbit ",
                _ => "revsh.w ",
            };
            return b.put(name) && b.reg(w >> 8 & 15) && b.put(", ") && b.reg(w & 15);
        }
        0xf3c0_0000 | 0xf340_0000 => {
            let lsb = (w >> 10 & 28) | (w >> 6 & 3);
            let width = (w & 31) + 1;
            return b.put(if code == 0xf3c0_0000 {
                "ubfx "
            } else {
                "sbfx "
            }) && b.reg(w >> 8 & 15)
                && b.put(", ")
                && b.reg(w >> 16 & 15)
                && b.put(", #")
                && b.dec(lsb)
                && b.put(", #")
                && b.dec(width);
        }
        0xf360_0000 => {
            let lsb = (w >> 10 & 28) | (w >> 6 & 3);
            let width = (w & 31) + 1 - lsb;
            return b.put("bfi ")
                && b.reg(w >> 8 & 15)
                && b.put(", ")
                && b.reg(w >> 16 & 15)
                && b.put(", #")
                && b.dec(lsb)
                && b.put(", #")
                && b.dec(width);
        }
        0xf36f_0000 => {
            let lsb = (w >> 10 & 28) | (w >> 6 & 3);
            let width = (w & 31) + 1 - lsb;
            return b.put("bfc ")
                && b.reg(w >> 8 & 15)
                && b.put(", #")
                && b.dec(lsb)
                && b.put(", #")
                && b.dec(width);
        }
        _ => {}
    }
    if code & 0xfe00_0000 == 0xf800_0000 {
        let key = code & 0xff70_0000;
        let implicit_wide = code & 0x0000_0800 != 0;
        let n = w >> 16 & 15;
        let d = w >> 12 & 15;
        let up = w & 0x0080_0000 != 0;
        if d == 15 && matches!(key, 0xf810_0000 | 0xf830_0000 | 0xf910_0000) {
            return false;
        }
        if code & 0x0000_f0ff != 0 {
            return false;
        }
        if n == 13 && (w & 255) == 4 {
            if code == 0xf840_0d00 {
                return b.put("push.w {") && b.reg(d) && b.byte(b'}');
            }
            if code == 0xf850_0b00 {
                return b.put("pop.w {") && b.reg(d) && b.byte(b'}');
            }
        }
        let unpriv = n != 15 && !up && code & 0xf00 == 0xe00;
        let name = if unpriv {
            match key {
                0xf800_0000 => "strbt ",
                0xf810_0000 => "ldrbt ",
                0xf820_0000 => "strht ",
                0xf830_0000 => "ldrht ",
                0xf840_0000 => "strt ",
                0xf850_0000 => "ldrt ",
                0xf910_0000 => "ldrsbt ",
                0xf930_0000 => "ldrsht ",
                _ => return false,
            }
        } else if implicit_wide {
            match key {
                0xf800_0000 => "strb ",
                0xf810_0000 => "ldrb ",
                0xf820_0000 => "strh ",
                0xf830_0000 => "ldrh ",
                0xf840_0000 => "str ",
                0xf850_0000 => "ldr ",
                0xf910_0000 => "ldrsb ",
                0xf930_0000 => "ldrsh ",
                _ => return false,
            }
        } else {
            match key {
                0xf800_0000 => "strb.w ",
                0xf810_0000 => "ldrb.w ",
                0xf820_0000 => "strh.w ",
                0xf830_0000 => "ldrh.w ",
                0xf840_0000 => "str.w ",
                0xf850_0000 => "ldr.w ",
                0xf910_0000 => "ldrsb.w ",
                0xf930_0000 => "ldrsh.w ",
                _ => return false,
            }
        };
        if !b.put(name) || !b.reg(d) || !b.put(", ") {
            return false;
        }
        if n == 15 {
            if code != (key | 0xf0000) {
                return false;
            }
            let off = (w & 4095) as i32 * if up { 1 } else { -1 };
            return b.hex32((pc & !3).wrapping_add_signed(off));
        }
        if !b.byte(b'[') || !b.reg(n) {
            return false;
        }
        if up {
            let off = w & 4095;
            return (off == 0 || (b.put(", #") && b.dec(off))) && b.byte(b']');
        }
        if w & 0x800 != 0 {
            let p = w & 1024 != 0;
            let u = w & 512 != 0;
            let wb = w & 256 != 0;
            let off = (w & 255) as i32 * if u { 1 } else { -1 };
            let neg_zero = off == 0 && !u;
            let post = !p;
            if (post || neg_zero || off != 0 || wb)
                && (!b.put(if post { "], #" } else { ", #" })
                    || !(if neg_zero { b.put("-0") } else { b.signed(off) }))
            {
                return false;
            }
            return post || (b.byte(b']') && (!wb || b.byte(b'!')));
        }
        if !b.put(", ") || !b.reg(w & 15) {
            return false;
        }
        let lsl = w >> 4 & 3;
        return (lsl == 0 || (b.put(", lsl #") && b.dec(lsl))) && b.byte(b']');
    }
    if code & 0xfe40_0000 == 0xe840_0000 && code & 0x0120_0000 != 0 && code & 0x0000_ffff == 0 {
        let n = w >> 16 & 15;
        let t = w >> 12 & 15;
        let t2 = w >> 8 & 15;
        let wb = w & (1 << 21) != 0;
        let load = w & (1 << 20) != 0;
        let post = w & (1 << 24) == 0;
        let u = w & (1 << 23) != 0;
        let off = (w & 255) as i32 * if u { 4 } else { -4 };
        if !b.put(if load { "ldrd " } else { "strd " })
            || !b.reg(t)
            || !b.put(", ")
            || !b.reg(t2)
            || !b.put(", ")
        {
            return false;
        }
        if n == 15 && !wb {
            return b.hex32((pc & !3).wrapping_add_signed(off));
        }
        let neg_zero = off == 0 && !u;
        if !b.byte(b'[') || !b.reg(n) {
            return false;
        }
        if (post || neg_zero || off != 0 || wb)
            && (!b.put(if post { "], #" } else { ", #" })
                || !(if neg_zero { b.put("-0") } else { b.signed(off) }))
        {
            return false;
        }
        return post || (b.byte(b']') && (!wb || b.byte(b'!')));
    }
    if matches!(code & 0xffc0_0000, 0xe880_0000 | 0xe900_0000) && code & 0x0000_ffff == 0 {
        let base = w >> 16 & 15;
        let list = w & 0xffff;
        let wb = w >> 21 & 1 != 0;
        let load = w >> 20 & 1 != 0;
        let addr = (w >> 23 & 3) as usize;
        let stack = base == 13 && wb && ((load && addr == 1) || (!load && addr == 2));
        if stack {
            return b.put(if load { "pop.w " } else { "push.w " }) && b.reg_list(list);
        }
        let name = if load {
            ["ldmda ", "ldm.w ", "ldmdb ", "ldmib "][addr]
        } else {
            ["stmda ", "stm.w ", "stmdb ", "stmib "][addr]
        };
        return b.put(name)
            && b.reg(base)
            && (!wb || b.byte(b'!'))
            && b.put(", ")
            && b.reg_list(list);
    }
    if code & 0xfe00_0000 == 0xea00_0000 {
        let (name, kind) = match code {
            0xea00_0000 => ("and.w ", 0),
            0xea10_0000 => ("ands.w ", 0),
            0xea10_0f00 => ("tst.w ", 1),
            0xea20_0000 => ("bic.w ", 0),
            0xea30_0000 => ("bics.w ", 0),
            0xea40_0000 => ("orr.w ", 0),
            0xea50_0000 => ("orrs.w ", 0),
            0xea4f_0000 => ("mov.w ", 2),
            0xea5f_0000 => ("movs.w ", 2),
            0xea60_0000 => ("orn ", 0),
            0xea70_0000 => ("orns ", 0),
            0xea6f_0000 => ("mvn.w ", 2),
            0xea7f_0000 => ("mvns.w ", 2),
            0xea80_0000 => ("eor.w ", 0),
            0xea90_0000 => ("eors.w ", 0),
            0xea90_0f00 => ("teq.w ", 1),
            0xeb00_0000 => ("add.w ", 0),
            0xeb10_0000 => ("adds.w ", 0),
            0xeb10_0f00 => ("cmn.w ", 1),
            0xeb40_0000 => ("adc.w ", 0),
            0xeb50_0000 => ("adcs.w ", 0),
            0xeb60_0000 => ("sbc.w ", 0),
            0xeb70_0000 => ("sbcs.w ", 0),
            0xeba0_0000 => ("sub.w ", 0),
            0xebb0_0000 => ("subs.w ", 0),
            0xebb0_0f00 => ("cmp.w ", 1),
            0xebc0_0000 => ("rsb ", 0),
            0xebd0_0000 => ("rsbs ", 0),
            _ => return false,
        };
        let n = w >> 16 & 15;
        let d = w >> 8 & 15;
        let m = w & 15;
        let skind = w >> 4 & 3;
        let raw_amt = (w >> 10 & 28) | (w >> 6 & 3);
        let has_shift = skind != 0 || raw_amt != 0;
        if (code == 0xea4f_0000 || code == 0xea5f_0000) && has_shift {
            let s = code == 0xea5f_0000;
            if skind == 3 && raw_amt == 0 {
                return b.put(if s { "rrxs " } else { "rrx " })
                    && b.reg(d)
                    && b.put(", ")
                    && b.reg(m);
            }
            let sname = if s {
                ["lsls.w ", "lsrs.w ", "asrs.w ", "rors.w "]
            } else {
                ["lsl.w ", "lsr.w ", "asr.w ", "ror.w "]
            }[skind as usize];
            let amt = if raw_amt == 0 && (skind == 1 || skind == 2) {
                32
            } else {
                raw_amt
            };
            return b.put(sname)
                && b.reg(d)
                && b.put(", ")
                && b.reg(m)
                && b.put(", #")
                && b.dec(amt);
        }
        if !b.put(name) {
            return false;
        }
        let ok = match kind {
            1 => b.reg(n) && b.put(", ") && b.reg(m),
            2 => b.reg(d) && b.put(", ") && b.reg(m),
            _ => b.reg(d) && b.put(", ") && b.reg(n) && b.put(", ") && b.reg(m),
        };
        return ok && (!has_shift || b.shift(skind, raw_amt));
    }
    if code & 0xfa00_0000 == 0xf000_0000 {
        let bits = (w & 255) | (w >> 4 & 0x700) | (w >> 15 & 0x800);
        let d = w >> 8 & 15;
        let n = w >> 16 & 15;
        if code == 0xf20f_0000 {
            let sub = w & 0x0080_0000 != 0;
            if sub && bits == 0 {
                return false;
            }
            let target = if sub {
                (pc & !3).wrapping_sub(bits)
            } else {
                (pc & !3).wrapping_add(bits)
            };
            return b.put("adr.w ") && b.reg(d) && b.put(", ") && b.hex32(target);
        }
        let (name, kind) = match code {
            0xf000_0000 => ("and ", 0),
            0xf010_0000 => ("ands ", 0),
            0xf010_0f00 => ("tst.w ", 1),
            0xf020_0000 => ("bic ", 0),
            0xf030_0000 => ("bics ", 0),
            0xf040_0000 => ("orr ", 0),
            0xf050_0000 => ("orrs ", 0),
            0xf04f_0000 => ("mov.w ", 2),
            0xf05f_0000 => ("movs.w ", 2),
            0xf060_0000 => ("orn ", 0),
            0xf070_0000 => ("orns ", 0),
            0xf06f_0000 => ("mvn ", 2),
            0xf07f_0000 => ("mvns ", 2),
            0xf080_0000 => ("eor ", 0),
            0xf090_0000 => ("eors ", 0),
            0xf090_0f00 => ("teq.w ", 1),
            0xf100_0000 => ("add.w ", 0),
            0xf110_0000 => ("adds.w ", 0),
            0xf110_0f00 => ("cmn.w ", 1),
            0xf140_0000 => ("adc ", 0),
            0xf150_0000 => ("adcs ", 0),
            0xf160_0000 => ("sbc ", 0),
            0xf170_0000 => ("sbcs ", 0),
            0xf1a0_0000 => ("sub.w ", 0),
            0xf1b0_0000 => ("subs.w ", 0),
            0xf1b0_0f00 => ("cmp.w ", 1),
            0xf1c0_0000 => ("rsb.w ", 0),
            0xf1d0_0000 => ("rsbs.w ", 0),
            0xf200_0000 => ("addw ", 0),
            0xf2a0_0000 => ("subw ", 0),
            0xf240_0000 => ("movw ", 3),
            0xf2c0_0000 => ("movt ", 3),
            _ => return false,
        };
        let modified = w & 0x0200_0000 == 0;
        let val = if modified {
            t32_expand_imm(bits)
        } else if kind == 3 {
            bits | (n << 12)
        } else {
            bits
        };
        if !b.put(name) {
            return false;
        }
        return match kind {
            1 => b.reg(n) && b.put(", #") && b.dec(val),
            2 | 3 => b.reg(d) && b.put(", #") && b.dec(val),
            _ => b.reg(d) && b.put(", ") && b.reg(n) && b.put(", #") && b.dec(val),
        };
    }
    false
}
