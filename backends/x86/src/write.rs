use super::*;
use forms::{Form, Slot};
mod plain;

/// Only the completed, checked encoding is committed to caller storage.
/// The buffer leaves room for whole eight-byte stores past the last byte.
#[derive(Default)]
struct Bytes {
    buf: [u8; 24],
    len: usize,
}
impl Bytes {
    fn byte(&mut self, v: u8) -> Result<()> {
        if self.len >= 15 {
            return Err(Error::Invalid);
        }
        self.buf[self.len] = v;
        self.len += 1;
        Ok(())
    }
    fn number(&mut self, v: u64, n: u8) -> Result<()> {
        for &b in &v.to_le_bytes()[..n as usize] {
            self.byte(b)?
        }
        Ok(())
    }
    fn slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}
fn fits(value: i64, n: u8) -> bool {
    let k = 64 - n * 8;
    (value << k) >> k == value
}
/// The disp8 value of a displacement compressed by `tuple`, if it has one.
/// Tuples are powers of two, which avoids a division per memory operand.
#[inline(always)]
fn compressed(disp: i64, tuple: u8) -> Option<i64> {
    if tuple.is_power_of_two() {
        if disp & (i64::from(tuple) - 1) != 0 {
            return None;
        }
        let d = disp >> tuple.trailing_zeros();
        return fits(d, 1).then_some(d);
    }
    let divisor = i64::from(tuple);
    (disp % divisor == 0 && fits(disp / divisor, 1)).then(|| disp / divisor)
}
#[inline(always)]
fn delta(target: u64, next: u64, bits: u8, n: u8) -> Result<i64> {
    if target != wrap(target, bits) {
        return Err(Error::Range);
    }
    let d = target.wrapping_sub(next);
    let rel = match bits {
        16 => d as i16 as i64,
        32 => d as i32 as i64,
        _ => d as i64,
    };
    if !fits(rel, n) {
        Err(Error::Range)
    } else {
        Ok(rel)
    }
}

#[derive(Default)]
struct Parts {
    /// Five-bit register fields, before splitting into prefix and opcode bits.
    reg: u8,
    base: u8,
    index: u8,
    dst: u8,
    low_byte: bool,
    high_byte: bool,
    modrm: u8,
    sib: Option<u8>,
    disp: i64,
    disp_len: u8,
    pc: Option<u64>,
}
/// Register operands a general, vector or address field can hold, by ID:
/// the width in bits, the encoded field and whether it is AH–BH or an
/// SPL–DIL style low byte. Zero marks IDs these fields never encode:
/// segment, system, x87, opmask, MMX, tile and bound registers.
const FIELD_SHIFT: u32 = 16;
const HIGH_BYTE: u32 = 1 << 22;
const LOW_BYTE: u32 = 1 << 23;
const GENERAL: u32 = 1 << 24;
static REGISTERS: [u32; Register::BSR0.id() as usize + 1] = {
    let mut table = [0; Register::BSR0.id() as usize + 1];
    let mut id = 1;
    while id < table.len() {
        let r = Register(id as u16);
        if !(r.segment_field()
            || r.is_system()
            || r.is_st()
            || r.is_opmask()
            || r.is_mm()
            || r.is_tmm()
            || r.is_bnd())
        {
            let field = if r.is_high8() {
                r.index() + 4
            } else {
                r.index()
            };
            table[id] = GENERAL
                | r.bits() as u32
                | (field as u32) << FIELD_SHIFT
                | if r.is_high8() {
                    HIGH_BYTE
                } else if r.bits() == 8 && r.index() >= 4 {
                    LOW_BYTE
                } else {
                    0
                };
        }
        id += 1;
    }
    table
};

impl Parts {
    #[inline(always)]
    fn register(&mut self, arg: Operand<'_>, n: u8) -> Result<u8> {
        let Operand::Reg(id) = arg else {
            return Err(Error::Operand);
        };
        let e = REGISTERS.get(usize::from(id)).copied().unwrap_or(0);
        if e & GENERAL == 0 || e & 0xffff != u32::from(n) * 8 {
            return Err(Error::Operand);
        }
        self.high_byte |= e & HIGH_BYTE != 0;
        self.low_byte |= e & LOW_BYTE != 0;
        Ok((e >> FIELD_SHIFT) as u8 & 0x3f)
    }
    /// `register` for an address register of `n` bytes, two or more,
    /// which is never a byte register and so sets no byte flag.
    #[inline(always)]
    fn address(id: u16, n: u8) -> Option<u8> {
        let e = REGISTERS.get(usize::from(id)).copied().unwrap_or(0);
        if e & GENERAL == 0 || e & 0xffff != u32::from(n) * 8 {
            return None;
        }
        Some((e >> FIELD_SHIFT) as u8 & 0x3f)
    }
    // Scale only disp8. Wider displacements and PC-relative fields carry byte offsets.
    fn displacement(&mut self, force: bool, n: u8, tuple: u8) -> Result<()> {
        if self.disp == 0 && !force {
            self.disp_len = 0
        } else if let Some(d) = compressed(self.disp, tuple) {
            self.disp = d;
            self.disp_len = 1
        } else if fits(self.disp, n) {
            self.disp_len = n
        } else {
            return Err(Error::Range);
        }
        Ok(())
    }
    fn mem16(&mut self, m: Memory, tuple: u8) -> Result<()> {
        if m.scale > 1 || m.target.is_some() {
            return Err(Error::Operand);
        }
        if m.base == 0 && m.index == 0 {
            if !(i16::MIN as i64..=u16::MAX as i64).contains(&m.displacement) {
                return Err(Error::Range);
            }
            self.modrm = 6;
            self.disp_len = 2;
            return Ok(());
        }
        let (rm, _, _) = modrm16_pair(m.base, m.index).ok_or(Error::Operand)?;
        self.displacement(rm == 6, 2, tuple)?;
        self.modrm = rm | mod_bits(self.disp_len);
        Ok(())
    }
    fn memory(
        &mut self,
        m: Memory,
        bits: u8,
        mode: u32,
        tuple: u8,
        vsib: u8,
        force_sib: bool,
    ) -> Result<()> {
        self.disp = m.displacement;
        if bits == 16 {
            return self.mem16(m, tuple);
        }
        if let Some(target) = m.target {
            if force_sib || vsib != 0 || mode != 64 || m.base != 0 || m.index != 0 || m.scale > 1 {
                return Err(Error::Operand);
            }
            self.pc = Some(target);
            self.modrm = 5;
            self.disp_len = 4;
            return Ok(());
        }
        if m.base != 0 {
            self.base = self.register(Operand::Reg(m.base), bits / 8)?
        }
        if vsib != 0 {
            self.index = self.register(Operand::Reg(m.index), vsib)?;
            self.dst = self.index & 16;
            self.index &= 15;
        } else if m.index != 0 {
            self.index = self.register(Operand::Reg(m.index), bits / 8)?
        }
        if vsib == 0 && self.index == 4 {
            return Err(Error::Operand);
        }
        let scale = match m.scale {
            0 | 1 => 0,
            2 => 1,
            4 => 2,
            8 => 3,
            _ => return Err(Error::Operand),
        };
        let base = self.base & 7;
        if m.base == 0 {
            let max = if bits == 32 {
                u32::MAX as i64
            } else {
                i32::MAX as i64
            };
            if !(i32::MIN as i64..=max).contains(&self.disp) {
                return Err(Error::Range);
            }
            self.disp_len = 4;
        } else {
            self.displacement(base == 5, 4, tuple)?
        }
        let kind = if m.base == 0 {
            0
        } else {
            mod_bits(self.disp_len)
        };
        if force_sib || m.index != 0 || scale != 0 || base == 4 || (m.base == 0 && mode == 64) {
            self.modrm = kind | 4;
            let index = if m.index == 0 { 4 } else { self.index & 7 };
            self.sib = Some((scale << 6) | (index << 3) | if m.base == 0 { 5 } else { base });
        } else {
            self.modrm = kind | if m.base == 0 { 5 } else { base }
        }
        Ok(())
    }
    /// `memory(m, bits, mode, 1, 0, false).ok()`, inline for the direct path.
    #[inline(always)]
    fn memory_plain(&mut self, m: Memory, bits: u8, mode: u32) -> Option<()> {
        if bits == 16 {
            return self.memory(m, bits, mode, 1, 0, false).ok();
        }
        self.disp = m.displacement;
        if let Some(target) = m.target {
            if mode != 64 || m.base != 0 || m.index != 0 || m.scale > 1 {
                return None;
            }
            self.pc = Some(target);
            self.modrm = 5;
            self.disp_len = 4;
            return Some(());
        }
        // Addresses here are 32 or 64 bits wide.
        if m.base != 0 {
            self.base = Self::address(m.base, bits / 8)?
        }
        if m.index != 0 {
            self.index = Self::address(m.index, bits / 8)?
        }
        if self.index == 4 {
            return None;
        }
        let scale = match m.scale {
            0 | 1 => 0,
            2 => 1,
            4 => 2,
            8 => 3,
            _ => return None,
        };
        let base = self.base & 7;
        let disp = self.disp;
        if m.base == 0 {
            let max = if bits == 32 {
                u32::MAX as i64
            } else {
                i32::MAX as i64
            };
            if !(i32::MIN as i64..=max).contains(&disp) {
                return None;
            }
            self.disp_len = 4;
        } else {
            // displacement(base == 5, 4, 1)
            self.disp_len = if disp == 0 && base != 5 {
                0
            } else if fits(disp, 1) {
                1
            } else if fits(disp, 4) {
                4
            } else {
                return None;
            };
        }
        let kind = if m.base == 0 {
            0
        } else {
            mod_bits(self.disp_len)
        };
        if m.index != 0 || scale != 0 || base == 4 || (m.base == 0 && mode == 64) {
            self.modrm = kind | 4;
            let index = if m.index == 0 { 4 } else { self.index & 7 };
            self.sib = Some((scale << 6) | (index << 3) | if m.base == 0 { 5 } else { base });
        } else {
            self.modrm = kind | if m.base == 0 { 5 } else { base }
        }
        Some(())
    }
    fn prefix(&self, f: Form, p: Profile, mods: u64, out: &mut Bytes) -> Result<()> {
        let mode = p.mode;
        let width = |os, w| forms::profile_size(p, f.op, f.g, os, w);
        let simd0f = simd0f::applies(f);
        let mmx = !simd0f && mmx::contains(f.op, f.g, f.size);
        let tile = amx::contains(f.op);
        let simd = tile || mmx || simd0f || vector::is_vector(f.op);
        let legacy38 = apx::legacy38(f.op, mods);
        let scalar_vex = apx::scalar_vex(f.op) && mods & EVEX == 0;
        let xop = xop::contains(f.op);
        let vex = vector::vex(f.op) || scalar_vex || xop || tile || simd0f && f.op >= 0x300;
        let map38 = map38::contains(f.op);
        let map3a = map3a::contains(f.op);
        let map = if tile {
            if matches!(f.op, 0xcfd | 0xcf8 | 0xcf9) {
                5
            } else {
                2
            }
        } else if xop {
            xop::map(f.op)
        } else if map56::contains(f.op) {
            if f.op >= map56::M6 { 6 } else { 5 }
        } else if map3a {
            3
        } else if matches!(f.op, msr::USER | msr::SYSTEM) {
            7
        } else if map38 || scalar_vex && f.op >= 0x5e0 {
            2
        } else {
            1
        };
        let mandatory = matches!(
            f.op,
            forms::TRAILING | forms::LEADING | forms::POP_COUNT | forms::ENDBR32 | forms::ENDBR64
        );
        let mut rep = 0;
        let (os, w) = if system::reg_move(f.op) || matches!(f.op, 0x178 | 0x179 | 0x109) {
            if f.op == 0x109 {
                rep = match f.g {
                    2 => 0xf3,
                    3 => 0xf2,
                    _ => 0,
                };
            }
            (false, false)
        } else if f.op == historical::KEY {
            (
                historical::commit(f) || matches!(f.size, 2 | 4) && (mode == 16) != (f.size == 2),
                false,
            )
        } else if xop
            || knc::contains(f.op)
            || f.op == cyrix::OP
            || padlock::opcode(f.op)
            || matches!(f.op, d3now::FEMMS | d3now::ESCAPE)
        {
            (false, false)
        } else if mpx::kind(f.op, f.g).is_some() {
            rep = match f.g {
                2 => 0xf3,
                3 => 0xf2,
                _ => 0,
            };
            (f.g == 1, false)
        } else if descriptor::contains(f.op, f.g, f.subop) {
            let (os, prefix, w) = descriptor::prefix(f, mode);
            rep = prefix;
            (os, w)
        } else if state::contains(f.op, f.g) {
            let (os, prefix, w) = state::prefix(f, mode);
            rep = prefix;
            (os, w)
        } else if fixed01::contains(f.op, f.g) {
            let (_, prefix, _) = fixed01::encoding(f)?;
            if matches!(prefix, 0xf2 | 0xf3) {
                rep = prefix;
            }
            (prefix == 0x66, false)
        } else if simd0f {
            if vex || simd0f::fence(f) {
                (false, false)
            } else {
                rep = match f.g & 3 {
                    2 => 0xf3,
                    3 => 0xf2,
                    _ => 0,
                };
                (f.g & 3 == 1, f.g & 4 != 0)
            }
        } else if mmx {
            (f.g == 1, mmx::wide(f))
        } else if legacy38 {
            let (os, prefix, w) = apx::legacy38_prefix(f, mode);
            rep = prefix;
            (os, w)
        } else if apx::custom(f.op) {
            (false, false)
        } else if simd {
            (f.g & 3 == 1 && !vex, map3a && !vex && f.g & 4 != 0)
        } else if width(false, false) == f.size {
            (false, false)
        } else if width(true, false) == f.size {
            (true, false)
        } else if width(false, true) == f.size {
            (false, true)
        } else {
            return Err(Error::Operand);
        };
        let w = w || mods & PPX != 0;
        if mods & LOCK != 0 || system::reg_move(f.op) && f.g == 1 {
            out.byte(0xf0)?
        }
        let seg = ((mods & SEGMENT_MASK) >> 8) as u8;
        if seg != 0 {
            if !matches!(seg, 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65) {
                return Err(Error::Operand);
            }
            out.byte(seg)?;
        }
        // Keep mandatory prefixes next to REX / the map.
        let early_address = legacy38
            || mpx::kind(f.op, f.g).is_some()
            || simd
            || keylocker::operation(f.op, f.g, f.subop).is_some()
            || state::contains(f.op, f.g)
            || fixed01::contains(f.op, f.g)
            || descriptor::contains(f.op, f.g, f.subop)
            || matches!(f.op, 0x210 | 0x211) && matches!(f.g, 2 | 3);
        if early_address && mods & ADDR_OVERRIDE != 0 {
            out.byte(0x67)?;
        }
        if os && mods & EVEX == 0 || mods & (REL_IP_OVERRIDE | HINT_66) != 0 {
            out.byte(0x66)?
        }
        if rep != 0 {
            out.byte(rep)?
        } else if f.op == forms::PAUSE
            || (simd && f.g == 2 && !vex && !mmx::shift(f.op))
            || mandatory
            || (f.op == 0x11e && matches!(f.g, 1 | 7))
        {
            out.byte(0xf3)?
        } else if simd && f.g == 3 && !vex {
            out.byte(0xf2)?
        }
        if !early_address && mods & ADDR_OVERRIDE != 0 {
            out.byte(0x67)?
        }
        if mods & HINT_F3 != 0 {
            out.byte(0xf3)?;
        } else if mods & HINT_F2 != 0 {
            out.byte(0xf2)?;
        }
        let r = self.reg;
        let x = self.index;
        let b = self.base;
        if knc::contains(f.op) {
            let register = self.modrm >= 0xc0;
            let (map, _, mvex) = knc::prefix(f, mods, register);
            if x >= 16 || b >= 16 && (!register || mvex.is_none()) || mvex.is_none() && r >= 16 {
                return Err(Error::Operand);
            }
            let p1 = (f.g & 4) << 5 | (!self.dst & 15) << 3 | (f.g & 3);
            if mvex.is_none() && map == 1 && p1 & 0x80 == 0 && (b | x) < 8 {
                out.byte(0xc5)?;
                return out.byte((!r & 8) << 4 | p1);
            }
            let xb = if register && mvex.is_some() {
                b >> 1
            } else {
                x
            };
            let r4 = if mvex.is_some() { !r & 16 } else { 0 };
            out.byte(if mvex.is_some() { 0x62 } else { 0xc4 })?;
            out.byte((!r & 8) << 4 | (!xb & 8) << 3 | (!b & 8) << 2 | r4 | map)?;
            out.byte(p1)?;
            if let Some(d) = mvex {
                out.byte(d | (!self.dst & 16) >> 1)?;
            }
            return Ok(());
        }
        // The KNC decoder owns every C4/C5/62 prefix. Even a synthetic
        // profile enabling modern extensions must keep that dialect.
        // Native KNC forms returned above. XOP uses a distinct 8F prefix.
        if p.extensions_1 & KNC != 0 && (mods & EVEX != 0 || vex && !xop) {
            return Err(Error::Profile);
        }
        if f.is_evex_vector() || tile && mods & EVEX != 0 {
            let register = self.modrm >= 0xc0;
            if mode != 64 && (r | x | b | self.dst) >= 8 {
                return Err(Error::Operand);
            }
            let vector_rm = register && !apx::vector_gpr_rm(f.op, f.g & 3);
            let xbit = if vector_rm { b >> 1 } else { x };
            let b4 = if vector_rm { 0 } else { (b & 16) >> 1 };
            let control = evex::rc(mods);
            let ll = match control {
                1..=4 => control - 1,
                5 => 0,
                _ => match f.size {
                    64 => 2,
                    32 => 1,
                    _ => 0,
                },
            };
            out.byte(0x62)?;
            out.byte(
                ((!r & 8) << 4) | ((!xbit & 8) << 3) | ((!b & 8) << 2) | (!r & 16) | b4 | map,
            )?;
            let w = if map == 1 && f.g == 6 || matches!(f.op, 0x312 | 0x316) && f.g == 12 {
                0
            } else {
                (f.g & 4) << 5
            };
            out.byte(w | ((!self.dst & 15) << 3) | ((!x & 16) >> 2) | (f.g & 3))?;
            out.byte(
                (u8::from(mods & ZEROING != 0) << 7)
                    | (ll << 5)
                    | (u8::from(mods & (BROADCAST | ROUNDING) != 0) << 4)
                    | ((!self.dst & 16) >> 1)
                    | ((mods & MASK) >> 16) as u8,
            )?;
            return Ok(());
        }
        let ext = (r | x | b) >= 8 || w || self.low_byte || mods & APX_BITS != 0;
        if ext && (mode != 64 || self.high_byte) {
            return Err(Error::Operand);
        }
        if vex {
            if (r | x | b | self.dst) >= 16 || (mode != 64 && self.dst >= 8) {
                return Err(Error::Operand);
            }
            let pp = if xop {
                u8::from(xop::wide(f)) << 7
            } else if scalar_vex {
                let (pp, wide) = apx::prefix(f);
                pp | (u8::from(wide) << 7)
            } else if map38 || map3a || simd0f {
                (f.g & 3) | ((f.g & 4) << 5)
            } else if f.g >= 4 {
                2 | (f.g & 1)
            } else {
                f.g
            };
            let l = f.size == 32 || f.slots[1] == Slot::VMask;
            let payload = ((!self.dst & 15) << 3) | (u8::from(l) << 2) | pp;
            if map == 1 && x < 8 && b < 8 && payload & 0x80 == 0 {
                out.byte(0xc5)?;
                out.byte(((!r & 8) << 4) | payload)?;
            } else {
                out.byte(if xop { 0x8f } else { 0xc4 })?;
                out.byte(((!r & 8) << 4) | ((!x & 8) << 3) | ((!b & 8) << 2) | map)?;
                out.byte(payload)?;
            }
            return Ok(());
        }
        if mods & EVEX != 0 {
            out.byte(0x62)?;
            out.byte(
                ((!r & 8) << 4)
                    | ((!x & 8) << 3)
                    | ((!b & 8) << 2)
                    | (!r & 16)
                    | ((b & 16) >> 1)
                    | match f.op {
                        0x590..=0x593 => 1,
                        0x5f0 => 3,
                        0x5e0..=0x5f7 => 2,
                        msr::USER | msr::SYSTEM => 7,
                        _ => 4,
                    },
            )?;
            let (pp, w) = if apx::custom(f.op) {
                apx::prefix(f)
            } else {
                (os as u8, w)
            };
            let p1 = ((w as u8) << 7) | ((!x & 16) >> 2) | pp;
            if conditional::applies(f.op, f.g, mods) {
                out.byte(p1 | (((mods & DFV) >> 32) as u8) << 3)?;
                out.byte(((mods & SCC) >> 28) as u8)?;
                return Ok(());
            }
            out.byte(p1 | ((!self.dst & 15) << 3))?;
            out.byte(
                ((!self.dst & 16) >> 1)
                    | if mods & NF != 0 || apx::move_cc(f.op, f.g) && f.g & 1 != 0 {
                        4
                    } else {
                        0
                    }
                    | if mods & (NDD | ZU) != 0 || forms::stack_pair(f.op, f.g, mods) {
                        16
                    } else {
                        0
                    },
            )?;
            return Ok(());
        }
        let rex = ((w as u8) << 3) | ((r & 8) >> 1) | ((x & 8) >> 2) | ((b & 8) >> 3);
        if mods & REX2 != 0 {
            out.byte(0xd5)?;
            // The PAUSE key has bit 8 set, but its opcode is in map 0.
            let map1 = f.op & 0x100 != 0 && f.op != forms::PAUSE;
            out.byte(
                if map1 || mandatory || simd { 0x80 } else { 0 }
                    | ((r & 16) << 2)
                    | ((x & 16) << 1)
                    | (b & 16)
                    | rex,
            )?;
        } else {
            if (r | x | b) >= 16 {
                return Err(Error::Operand);
            }
            if ext {
                out.byte(0x40 | rex)?
            }
            if (0x100..0x200).contains(&f.op) && !cyrix::esc(f) || mandatory || simd || legacy38 {
                out.byte(0x0f)?
            }
            if map38 || legacy38 {
                out.byte(0x38)?;
            } else if map3a {
                out.byte(0x3a)?;
            }
        }
        Ok(())
    }
}
fn mod_bits(n: u8) -> u8 {
    match n {
        0 => 0,
        1 => 0x40,
        _ => 0x80,
    }
}

/// Encode `i` at `ip` into `out` and return the length. The bytes are
/// those of a checked encoding of the record's form and operands; a record
/// the encoder cannot represent returns an error and writes nothing. An
/// `out` too short for the encoding returns `Capacity` with the length.
pub fn encode(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    let mut b = Bytes::default();
    if plain::encode(i, ip, &mut b).is_some() {
        return commit(&b, out);
    }
    general(i, ip, out)
}

/// As varcha_core::emit, inline: two overlapping fixed-size copies
/// instead of a call to `memcpy`.
#[inline(always)]
fn commit(b: &Bytes, out: &mut [u8]) -> Result<usize> {
    let n = b.len;
    let dst = out.get_mut(..n).ok_or(Error::Capacity(n))?;
    let src = &b.buf;
    if n >= 8 {
        dst[..8].copy_from_slice(&src[..8]);
        dst[n - 8..].copy_from_slice(&src[n - 8..n]);
    } else if n >= 4 {
        dst[..4].copy_from_slice(&src[..4]);
        dst[n - 4..].copy_from_slice(&src[n - 4..n]);
    } else if n > 0 {
        // One to three bytes: first, middle and last, which overlap. A
        // loop here became a call to `memcpy`.
        dst[0] = src[0];
        dst[n / 2] = src[n / 2];
        dst[n - 1] = src[n - 1];
    }
    Ok(n)
}

/// Encode a packed record under `profile`. The result, bytes and errors
/// included, is that of `encode(&inst.to_instruction(profile, &[]), ip, out)`.
/// Use an [`InstEncoder`] to encode many records under one profile: it
/// checks the profile once.
pub fn encode_inst(inst: &Inst, profile: Profile, ip: u64, out: &mut [u8]) -> Result<usize> {
    InstEncoder::with_profile(profile).encode(inst, ip, out)
}

/// Encodes packed records under one profile.
///
/// Most compiled code encodes through a direct path for the plain integer
/// and legacy SSE forms, which reads the packed fields without expanding
/// the record. Every other record, every error included, is expanded with
/// [`Inst::to_instruction`] and goes to [`encode`].
///
/// ```
/// use varcha_x86::{CompactDecoder, DEFAULT, InstEncoder};
/// let code = [0x48, 0x8b, 0x44, 0x24, 0x20];
/// let i = CompactDecoder::new(DEFAULT)?.decode_inst(&code, 0x1000, true)?;
/// let e = InstEncoder::new(DEFAULT)?;
/// let mut out = [0u8; 15];
/// let n = e.encode(&i, 0x2000, &mut out)?;
/// assert_eq!(&out[..n], &code);
/// # Ok::<(), varcha_core::Error>(())
/// ```
#[derive(Clone, Copy, Debug)]
pub struct InstEncoder {
    profile: Profile,
    /// The direct path serves the profile.
    direct: bool,
}

impl InstEncoder {
    /// An encoder for `profile`. Returns `Profile` for a profile that
    /// [`check_profile`] rejects; [`encode_inst`] then fails the same way
    /// for every record.
    pub fn new(profile: Profile) -> Result<Self> {
        check(profile)?;
        Ok(Self::with_profile(profile))
    }
    #[inline(always)]
    fn with_profile(profile: Profile) -> Self {
        Self {
            profile,
            direct: plain::serves(&profile),
        }
    }
    /// The profile records are encoded under.
    pub fn profile(&self) -> Profile {
        self.profile
    }
    /// Encode one record at `ip`, as [`encode_inst`] with this profile.
    #[inline]
    pub fn encode(&self, inst: &Inst, ip: u64, out: &mut [u8]) -> Result<usize> {
        let mut b = Bytes::default();
        if self.direct && plain::encode_inst(inst, &self.profile, ip, &mut b).is_some() {
            return commit(&b, out);
        }
        self.expanded(inst, ip, out)
    }
    #[inline(never)]
    fn expanded(&self, inst: &Inst, ip: u64, out: &mut [u8]) -> Result<usize> {
        if self.profile.target != Target::X86 || self.profile.mode != inst.mode() {
            return Err(Error::Profile);
        }
        encode(&inst.to_instruction(self.profile, &[]), ip, out)
    }
}

/// The checked encoder for every form. It owns validation and error precedence.
/// Kept out of line so that the direct path keeps a small frame.
#[inline(never)]
fn general(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<usize> {
    let f = forms::checked_form(i)?;
    let bits = address_bits(i.profile, i.modifiers);
    let mut parts = Parts::default();
    let mut count = usize::from(i.modifiers & NDD != 0);
    if count != 0 {
        parts.dst = parts.register(i.operands[0], f.size)?
    }
    let mut imm = (0u64, 0u8);
    let mut second = (0u64, 0u8);
    let mut branch = None;
    let mut opcode = if msr::contains(f.op) {
        if f.op == msr::SYSTEM { 0xf6 } else { 0xf8 }
    } else if f.op == cyrix::OP {
        cyrix::encoding(f)?[usize::from(!cyrix::esc(f))]
    } else if apx::legacy38(f.op, i.modifiers) {
        apx::legacy38_opcode(f)
    } else {
        forms::opcode(f.op)
    };
    if f.op == cyrix::OP {
        if cyrix::esc(f) {
            parts.modrm = cyrix::encoding(f)?[1];
        }
    } else if let Some(byte) = rtm::fixed_modrm(f.op, f.g, f.subop) {
        parts.modrm = byte;
    } else if f.op == historical::KEY {
        (opcode, parts.reg, parts.modrm) = historical::encoding(f)?;
    } else if fixed01::contains(f.op, f.g) {
        parts.modrm = fixed01::encoding(f)?.0;
    } else if f.op == ace::BSR {
        parts.reg = 0;
    } else if amx::contains(f.op) || f.op == ace::INIT {
        // TILERELEASE fixes C0. TILEZERO uses r/m=0. Other forms
        // replace this byte with a tile r/m or encoded address below.
        parts.modrm = 0xc0;
    } else if knc::contains(f.op) {
        parts.reg = knc::prefix(f, i.modifiers, false).1.unwrap_or(0);
    } else if padlock::opcode(f.op) {
        parts.modrm = 0xc0;
        parts.reg = f.g & 7;
    } else if f.op == map3a::HRESET_OP {
        parts.modrm = 0xc0;
    } else if simd0f::fence(f) {
        parts.reg = f.g;
        parts.modrm = 0xc0 | f.subop;
    } else if let Some(reg) = simd0f::fixed_reg(f) {
        parts.reg = reg;
    } else if f.op == 0x6d8 || map1::shift(f.op) || map2::prefetch(f.op) {
        parts.reg = f.subop;
    } else if matches!(f.op, 0xd8..=0xdf) && f.g >= 8 {
        parts.reg = f.g & 7;
        parts.modrm = 0xc0 | f.subop;
    } else if f.g != forms::NONE && (!apx::custom(f.op) || f.op == 0x5f3) {
        parts.reg = f.g
    }
    for slot in f.slots {
        let a = i.operands[if count == 2 && map3a::swap(f) {
            3
        } else {
            count
        }];
        match slot {
            Slot::StringMem(index) if a == strings::memory(index, bits, f.size) => {}
            Slot::Xlat if a == strings::xlat(bits) => {}
            Slot::Empty => break,
            Slot::Reg(n) => parts.reg = parts.register(a, n)?,
            Slot::Bnd => parts.reg = mpx::bound_field(a)?,
            Slot::System => {
                let Operand::Reg(id) = a else {
                    return Err(Error::Operand);
                };
                let r = Register::from_id(id)?;
                if r.bits() != u16::from(f.size) * 8
                    || !r.is_system()
                    || r.is_tr() != (f.op >= 0x124)
                    || r.is_dr() != (f.op & 1 != 0)
                {
                    return Err(Error::Operand);
                }
                parts.reg = if f.g == 1 {
                    if r.index() != 8 {
                        return Err(Error::Operand);
                    }
                    0
                } else {
                    r.index()
                };
            }
            Slot::Segment => {
                let Operand::Reg(id) = a else {
                    return Err(Error::Operand);
                };
                let reg = Register::from_id(id)?;
                if !segments::mov_selector(i.profile, f.op, reg) {
                    return Err(Error::Operand);
                }
                parts.reg = reg.index();
            }
            Slot::Stack => {
                let Operand::Reg(id) = a else {
                    return Err(Error::Operand);
                };
                let st = Register::from_id(id)?;
                if !st.is_st() {
                    return Err(Error::Operand);
                }
                parts.modrm |= st.index();
            }
            Slot::Tile | Slot::RmTile | Slot::VTile => {
                let Operand::Reg(id) = a else {
                    return Err(Error::Operand);
                };
                let r = Register::from_id(id)?;
                if !r.is_tmm() || amx::pair(f.op) && r.index() & 1 != 0 {
                    return Err(Error::Operand);
                }
                if slot == Slot::Tile {
                    parts.reg = r.index();
                } else if slot == Slot::VTile {
                    parts.dst = r.index();
                } else {
                    parts.modrm = 0xc0 | r.index();
                }
            }
            Slot::Mmx | Slot::RmMmx => {
                if let Operand::Mem(m) = a
                    && slot == Slot::RmMmx
                    && m.width == u16::from(f.memory_size(8, i.modifiers)) * 8
                {
                    parts.memory(m, bits, i.profile.mode, 1, 0, false)?
                } else {
                    let Operand::Reg(id) = a else {
                        return Err(Error::Operand);
                    };
                    let r = Register::from_id(id)?;
                    if !r.is_mm() {
                        return Err(Error::Operand);
                    }
                    if slot == Slot::Mmx {
                        parts.reg = r.index()
                    } else {
                        parts.modrm = 0xc0 | r.index()
                    }
                }
            }
            Slot::Mask | Slot::RmMask | Slot::VMask => {
                let Operand::Reg(id) = a else {
                    return Err(Error::Operand);
                };
                let k = Register::from_id(id)?;
                if !k.is_opmask() {
                    return Err(Error::Operand);
                }
                if slot == Slot::RmMask {
                    parts.modrm = 0xc0 | k.index();
                } else if slot == Slot::VMask {
                    parts.dst = k.index()
                } else {
                    parts.reg = k.index()
                }
            }
            Slot::VSource => parts.dst = parts.register(a, map38::source_size(f))?,
            Slot::Absolute => {
                let Operand::Mem(m) = a else {
                    return Err(Error::Operand);
                };
                if m.base != 0
                    || m.index != 0
                    || m.target.is_some()
                    || m.scale > 1
                    || m.width != u16::from(f.size) * 8
                {
                    return Err(Error::Operand);
                }
                if wrap(m.displacement as u64, bits) != m.displacement as u64 {
                    return Err(Error::Range);
                }
                parts.disp_len = bits / 8;
                parts.disp = m.displacement;
            }
            Slot::Embedded => parts.base = parts.register(a, f.size)?,
            Slot::Fixed(r) if a == r.operand() => {}
            Slot::One if a == Operand::Imm(1) => {}
            Slot::Rm(n) => match a {
                Operand::Reg(_) => {
                    parts.base = if mpx::kind(f.op, f.g) == Some(MpxOp::Bndmov) {
                        mpx::bound_field(a)?
                    } else {
                        parts.register(a, n)?
                    };
                    parts.modrm = 0xc0 | (parts.base & 7);
                }
                Operand::Mem(m) if m.width == f.memory_bits(f.memory_size(n, i.modifiers)) => {
                    let tuple = f.disp8_scale(f.memory_size(n, i.modifiers));
                    parts.memory(
                        m,
                        bits,
                        i.profile.mode,
                        tuple,
                        knc::index_size(f),
                        n == 0 && amx::contains(f.op),
                    )?
                }
                _ => return Err(Error::Operand),
            },
            Slot::Unsigned(n) => {
                let value = match a {
                    Operand::Imm(x) => x,
                    Operand::Signed(x) if fits(x, n) => x as u64 & (u64::MAX >> (64 - 8 * n)),
                    _ => return Err(Error::Operand),
                };
                if n < 8 && value >= 1u64 << (n * 8) {
                    return Err(Error::Range);
                }
                if imm.1 == 0 {
                    imm = (value, n);
                } else {
                    second = (value, n);
                }
            }
            Slot::Signed(n) => {
                let v = match a {
                    Operand::Signed(v) => v,
                    Operand::Imm(x) => i64::try_from(x).map_err(|_| Error::Range)?,
                    _ => return Err(Error::Operand),
                };
                if !fits(v, n) {
                    return Err(Error::Range);
                }
                imm = (v as u64, n)
            }
            Slot::Relative(n) => {
                let Operand::Target(t) = a else {
                    return Err(Error::Operand);
                };
                branch = Some(t);
                imm.1 = n;
            }
            Slot::AbsoluteTarget => {
                let Operand::Target(t) = a else {
                    return Err(Error::Operand);
                };
                imm = (t, 8);
            }
            Slot::FarPointer => {
                let pointer = FarPointer::unpack(a, width(i))?;
                imm = (u64::from(pointer.offset()), f.size);
                second = (u64::from(pointer.selector()), 2);
            }
            _ => return Err(Error::Operand),
        }
        count += 1;
    }
    if f.op == d3now::ESCAPE {
        imm = (u64::from(d3now::selector(f)?), 1);
    } else if map1::tail(f.op) || knc::tail(f) || f.op == 0x278 && f.g == 3 {
        let Operand::Imm(v) = i.operands[count] else {
            return Err(Error::Operand);
        };
        let dest = if imm.1 == 0 { &mut imm } else { &mut second };
        *dest = (u64::from(u8::try_from(v).map_err(|_| Error::Range)?), 1);
        count += 1;
    } else if map3a::contains(f.op) || xop::tail(f.op) {
        imm = (u64::from(map3a::encode_tail(f, i, &mut count)?), 1);
    }
    if i.operands[count..].iter().any(|a| *a != Operand::None) {
        return Err(Error::Operand);
    }
    if f.op == forms::XCHG_ACC && parts.base == 0 {
        return Err(Error::Operand);
    }
    let mut b = Bytes::default();
    // F3 90 selects PAUSE with any REX or REX2 payload, but F3 91
    // through F3 97 still encode XCHG.
    if f.op == forms::XCHG_ACC
        && i.modifiers & HINT_F3 != 0
        && parts.base & 7 == 0
        && i.profile.extensions_1 & NO_PAUSE == 0
    {
        return Err(Error::Operand);
    }
    parts.prefix(f, i.profile, i.modifiers, &mut b)?;
    let plus = if forms::embedded(f.op) {
        parts.base & 7
    } else {
        0
    };
    b.byte(opcode | plus)?;
    if matches!(f.op, forms::ENDBR32 | forms::ENDBR64) {
        b.byte(if f.op == forms::ENDBR32 { 0xfb } else { 0xfa })?;
    } else if f.op == 0x11e && f.g == 7 {
        b.byte(0xf8)?;
    }
    if f.modrm() {
        b.byte(parts.modrm | ((parts.reg & 7) << 3))?
    }
    if let Some(sib) = parts.sib {
        b.byte(sib)?
    }
    let next = ip.wrapping_add(
        b.len as u64 + u64::from(parts.disp_len) + u64::from(imm.1) + u64::from(second.1),
    );
    if let Some(target) = parts.pc {
        parts.disp = delta(target, next, bits, 4)?
    }
    if let Some(target) = branch {
        imm.0 = delta(target, next, relative_target_bits(i, imm.1), imm.1)? as u64
    }
    b.number(parts.disp as u64, parts.disp_len)?;
    b.number(imm.0, imm.1)?;
    if second.1 != 0 {
        b.number(second.0, second.1)?;
    }
    // A change of dialect must not silently turn a modern form into an
    // older operation, even when both use the same number of bytes.
    if i.profile.extensions_2 & (POP_CS | EARLY_JCC | EARLY_RET) != 0
        && early::shadows(i.profile.extensions_2, f.op, b.slice())
    {
        return Err(Error::Profile);
    }
    if i.profile.extensions_1 & cyrix::EXTENSIONS != 0
        && f.op != cyrix::OP
        && cyrix::shadows(i.profile, b.slice())
    {
        return Err(Error::Profile);
    }
    varcha_core::emit(out, b.slice())
}

/// Compute the field map of the new representation, including any displacement shrink.
/// The basic encoder avoids this extra decode when field information is unnecessary.
pub fn encode_fields(i: &Instruction<'_>, ip: u64, out: &mut [u8]) -> Result<(usize, Fields)> {
    let mut scratch = [0; 15];
    let n = encode(i, ip, &mut scratch)?;
    let (fresh, fields) = decode_fields(i.profile, &scratch[..n], ip, true)?;
    if fresh.code != i.code || fresh.bytes.len() != n {
        return Err(Error::Invalid);
    }
    varcha_core::emit(out, &scratch[..n])?;
    Ok((n, fields))
}

/// How an operand holds an absolute address that block layout can bind to
/// a label. Direct and IP-relative targets use `Operand::Target` and
/// `Memory::target` instead.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressField {
    /// A memory operand without base, index or IP-relative target: a ModRM
    /// disp16 or disp32 address or the moffs of an accumulator MOV.
    Memory,
    /// An immediate, zero- or sign-extended to the operand size.
    Immediate,
    /// The offset of a direct far JMP or CALL pointer. The selector stays.
    FarOffset,
}

/// The slot that operand `operand` fills, in the encoder's assignment, and
/// whether an earlier slot of the form takes the first immediate field.
fn operand_slot(f: Form, i: &Instruction<'_>, operand: usize) -> Option<(Slot, bool)> {
    let mut later = false;
    for (count, slot) in (usize::from(i.modifiers & NDD != 0)..).zip(f.slots) {
        if slot == Slot::Empty {
            break;
        }
        let index = if count == 2 && map3a::swap(f) {
            3
        } else {
            count
        };
        if index == operand {
            return Some((slot, later));
        }
        later |= matches!(
            slot,
            Slot::Unsigned(_)
                | Slot::Signed(_)
                | Slot::Relative(_)
                | Slot::AbsoluteTarget
                | Slot::FarPointer
        );
    }
    None
}

/// The low `bits` bits of `x`.
fn low(x: u64, bits: u32) -> u64 {
    if bits >= 64 { x } else { x & ((1 << bits) - 1) }
}

/// The kind and the address of an operand that holds an absolute address:
/// a memory address reduced to the address size, an immediate as the
/// operand-size value it supplies, or a far pointer offset. An immediate
/// must fill an immediate field of a checked form. The trailing control
/// byte of 0F 3A, XOP, 3DNow! and Knights Corner forms and the implicit
/// count of a shift by one do not. `None` for every other operand,
/// including direct and IP-relative targets.
pub fn address_operand(i: &Instruction<'_>, operand: usize) -> Option<(AddressField, u64)> {
    let a = *i.operands.get(operand)?;
    match a {
        Operand::Mem(m) => (m.base == 0 && m.index == 0 && m.target.is_none()).then(|| {
            let bits = address_bits(i.profile, i.modifiers);
            (AddressField::Memory, wrap(m.displacement as u64, bits))
        }),
        Operand::Imm(_) | Operand::Signed(_) => {
            let f = forms::checked_form(i).ok()?;
            let (slot, _) = operand_slot(f, i, operand)?;
            let value = match (slot, a) {
                (Slot::Unsigned(_), Operand::Imm(x)) => x,
                (Slot::Unsigned(n), Operand::Signed(x)) => low(x as u64, u32::from(n) * 8),
                (Slot::Signed(_), Operand::Signed(x)) => low(x as u64, u32::from(f.size) * 8),
                (Slot::Signed(_), Operand::Imm(x)) => low(x, u32::from(f.size) * 8),
                (Slot::FarPointer, _) => {
                    let pointer = FarPointer::unpack(a, width(i)).ok()?;
                    return Some((AddressField::FarOffset, u64::from(pointer.offset())));
                }
                _ => return None,
            };
            Some((AddressField::Immediate, value))
        }
        _ => None,
    }
}

/// Store `address` in an operand that [address_operand] accepts. Reports
/// `Operand` for any other operand and `Range` when the field cannot hold
/// the address: a memory address beyond the address size, an immediate
/// beyond its zero- or sign-extended field, or a far offset beyond its 16
/// or 32 bits. A sign-extended immediate receives the address as the
/// operand-size value, so `0xffff_ff80` fits a byte of a 32-bit operation.
/// A 64-bit ModRM address must sign-extend from 32 bits. The encoder
/// checks the rest of the instruction. A far pointer keeps its selector.
pub fn set_address(i: &mut Instruction<'_>, operand: usize, address: u64) -> Result<()> {
    let a = *i.operands.get(operand).ok_or(Error::Operand)?;
    let value = match a {
        Operand::Mem(mut m) if m.base == 0 && m.index == 0 && m.target.is_none() => {
            if wrap(address, address_bits(i.profile, i.modifiers)) != address {
                return Err(Error::Range);
            }
            m.displacement = address as i64;
            Operand::Mem(m)
        }
        Operand::Imm(_) | Operand::Signed(_) => {
            let f = forms::checked_form(i)?;
            match operand_slot(f, i, operand).ok_or(Error::Operand)?.0 {
                Slot::Unsigned(n) => {
                    if low(address, u32::from(n) * 8) != address {
                        return Err(Error::Range);
                    }
                    Operand::Imm(address)
                }
                Slot::Signed(n) => {
                    let bits = (u32::from(f.size) * 8).clamp(8, 64);
                    if low(address, bits) != address {
                        return Err(Error::Range);
                    }
                    let shift = 64 - bits;
                    let value = ((address << shift) as i64) >> shift;
                    if !fits(value, n) {
                        return Err(Error::Range);
                    }
                    Operand::Signed(value)
                }
                Slot::FarPointer => {
                    let pointer = FarPointer::unpack(a, width(i))?;
                    if low(address, u32::from(pointer.offset_bits())) != address {
                        return Err(Error::Range);
                    }
                    if pointer.offset_bits() == 16 {
                        FarPointer::new16(pointer.selector(), address as u16).operand()
                    } else {
                        FarPointer::new32(pointer.selector(), address as u32).operand()
                    }
                }
                _ => return Err(Error::Operand),
            }
        }
        _ => return Err(Error::Operand),
    };
    i.operands[operand] = value;
    Ok(())
}

/// The encoded field of an operand that [address_operand] accepts, from the
/// fields that [decode_fields] reports for the same instruction. A far
/// pointer's field covers its offset only.
pub fn address_span(i: &Instruction<'_>, fields: &Fields, operand: usize) -> Option<Span> {
    if address_operand(i, operand)?.0 == AddressField::Memory {
        return fields.displacement;
    }
    let f = forms::checked_form(i).ok()?;
    let (_, later) = operand_slot(f, i, operand)?;
    if later {
        fields.immediate2
    } else {
        fields.immediate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compressed displacements match the division they replace.
    #[test]
    fn compressed_displacement() {
        let check = |disp: i64| {
            for tuple in 1..=255u8 {
                let divisor = i64::from(tuple);
                let expected =
                    (disp % divisor == 0 && fits(disp / divisor, 1)).then(|| disp / divisor);
                assert_eq!(compressed(disp, tuple), expected, "{disp} {tuple}");
            }
        };
        for disp in [i64::MIN, i64::MAX, i64::MIN + 1] {
            check(disp);
        }
        for k in 0..64 {
            for d in -2..=2 {
                check((1i64 << k).wrapping_add(d));
                check((-1i64 << k).wrapping_add(d));
            }
        }
        for disp in -2000..2000 {
            check(disp);
        }
    }

    /// The inline memory rule matches the general one, field by field.
    #[test]
    fn memory_plain_matches_memory() {
        let mut seed = 0x853c_49e6_748f_ea9bu64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let registers = [
            0, 1, 33, 36, 37, 38, 39, 40, 65, 68, 69, 70, 72, 97, 100, 101, 102, 104, 105, 109,
            110, 133, 300,
        ];
        let displacements = [
            0,
            1,
            -1,
            0x7f,
            -0x80,
            0x80,
            -0x81,
            0x7fff_ffff,
            -0x8000_0000,
            0x8000_0000,
            0xffff_ffff,
            0x1_0000_0000,
        ];
        for _ in 0..200_000 {
            let pick = |v: u64, n: usize| (v % n as u64) as usize;
            let m = Memory {
                base: registers[pick(next(), registers.len())],
                index: registers[pick(next(), registers.len())],
                scale: [0, 1, 2, 3, 4, 8, 16][pick(next(), 7)],
                displacement: displacements[pick(next(), displacements.len())],
                width: 32,
                target: if next() % 5 == 0 { Some(next()) } else { None },
            };
            let bits = [16, 32, 64][pick(next(), 3)];
            let mode = [16, 32, 64][pick(next(), 3)];
            let (mut a, mut b) = (Parts::default(), Parts::default());
            let x = a.memory(m, bits, mode, 1, 0, false).ok();
            let y = b.memory_plain(m, bits, mode);
            assert_eq!(x, y, "{m:?} {bits} {mode}");
            if x.is_some() {
                assert_eq!(
                    (
                        a.reg,
                        a.base,
                        a.index,
                        a.dst,
                        a.low_byte,
                        a.high_byte,
                        a.modrm
                    ),
                    (
                        b.reg,
                        b.base,
                        b.index,
                        b.dst,
                        b.low_byte,
                        b.high_byte,
                        b.modrm
                    )
                );
                assert_eq!(
                    (a.sib, a.disp, a.disp_len, a.pc),
                    (b.sib, b.disp, b.disp_len, b.pc)
                );
            }
        }
    }

    /// The register table reproduces the original class and width checks.
    #[test]
    fn register_table() {
        fn original(p: &mut Parts, arg: Operand<'_>, n: u8) -> Result<u8> {
            let Operand::Reg(id) = arg else {
                return Err(Error::Operand);
            };
            let r = Register::from_id(id)?;
            if r.segment_field()
                || r.is_system()
                || r.is_st()
                || r.is_opmask()
                || r.is_mm()
                || r.is_tmm()
                || r.is_bnd()
                || r.bits() != n as u16 * 8
            {
                return Err(Error::Operand);
            }
            if r.is_high8() {
                p.high_byte = true;
                return Ok(r.index() + 4);
            }
            if n == 1 && r.index() >= 4 {
                p.low_byte = true
            }
            Ok(r.index())
        }
        for id in 0..=u16::MAX {
            for n in [0, 1, 2, 4, 8, 10, 16, 32, 64, 128, 255] {
                let (mut a, mut b) = (Parts::default(), Parts::default());
                let x = original(&mut a, Operand::Reg(id), n);
                let y = b.register(Operand::Reg(id), n);
                assert_eq!(x, y, "{id} {n}");
                assert_eq!(
                    (a.high_byte, a.low_byte),
                    (b.high_byte, b.low_byte),
                    "{id} {n}"
                );
            }
        }
    }
}
