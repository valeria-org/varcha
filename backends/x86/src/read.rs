use super::*;
use forms::{self, Slot};
mod compact;
pub use compact::{CompactDecoder, CompactInstruction};

/// A byte range of an encoding.
#[derive(Default, Copy, Clone, Debug, Eq, PartialEq)]
pub struct Span {
    /// Offset of the first byte from the start of the encoding.
    pub offset: u8,
    /// Number of bytes.
    pub len: u8,
}
/// The physical fields of one encoding, as offsets and spans from its
/// first byte.
#[derive(Default, Copy, Clone, Debug, Eq, PartialEq)]
pub struct Fields {
    /// Every byte before the opcode and its map escape, from offset zero:
    /// legacy prefixes, REX, REX2, VEX and EVEX.
    pub prefixes: Span,
    /// The final opcode byte, after any 0F, 0F38 or 0F3A escape.
    pub opcode: Span,
    /// Offset of the ModRM byte, if any.
    pub modrm: Option<u8>,
    /// Offset of the SIB byte, if any.
    pub sib: Option<u8>,
    /// The address displacement, if any.
    pub displacement: Option<Span>,
    /// The first immediate, if any.
    pub immediate: Option<Span>,
    /// Second physical immediate, independently editable (e.g. ENTER).
    pub immediate2: Option<Span>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    last: bool,
    fields: Fields,
}
impl Cursor<'_> {
    fn peek(&self) -> Result<u8> {
        self.peek_at(0)
    }
    fn peek_at(&self, distance: usize) -> Result<u8> {
        let pos = self.pos + distance;
        if pos >= 15 {
            return Err(Error::Invalid);
        }
        self.bytes.get(pos).copied().ok_or(if self.last {
            Error::Truncated
        } else {
            Error::NeedMore(1)
        })
    }
    fn byte(&mut self) -> Result<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Ok(b)
    }
    fn number(&mut self, n: u8, disp: bool) -> Result<u64> {
        let end = self.pos + n as usize;
        // Report an impossible field before requesting more input. No suffix
        // can shorten the prefix and field that already require over 15 bytes.
        if end > 15 {
            return Err(Error::Invalid);
        }
        varcha_core::require(self.bytes, end, self.last)?;
        let field = Span {
            offset: self.pos as u8,
            len: n,
        };
        if disp {
            self.fields.displacement = Some(field)
        } else if self.fields.immediate.is_some() {
            self.fields.immediate2 = Some(field)
        } else {
            self.fields.immediate = Some(field)
        }
        // Fixed-width reads let the compiler issue a single load without
        // reading a full word across the end of the supplied buffer.
        let value = match &self.bytes[self.pos..end] {
            [a] => u64::from(*a),
            [a, b] => u64::from(u16::from_le_bytes([*a, *b])),
            [a, b, c, d] => u64::from(u32::from_le_bytes([*a, *b, *c, *d])),
            [a, b, c, d, e, f, g, h] => u64::from_le_bytes([*a, *b, *c, *d, *e, *f, *g, *h]),
            _ => return Err(Error::Invalid),
        };
        self.pos = end;
        Ok(value)
    }
    fn signed(&mut self, n: u8, disp: bool) -> Result<i64> {
        let shift = 64 - n * 8;
        Ok(((self.number(n, disp)? << shift) as i64) >> shift)
    }
}
#[derive(Default)]
struct Prefix {
    structural_lock: bool,
    invalid_encoding: bool,
    r: u8,
    b: u8,
    x: u8,
    dst: u8,
    ext: bool,
    os: bool,
    w: bool,
    mods: u64,
    vector_size: u8,
    vsib_size: u8,
    pp: u8,
    apx_p2: u8,
}

impl Prefix {
    #[inline(always)]
    fn apply_rex(&mut self, rex: u8) {
        self.ext = true;
        let rex = if self.mods & REX2 == 0 { rex & 15 } else { rex };
        self.w = rex & 8 != 0;
        self.b = ((rex & 1) << 3) | (rex & 16);
        self.x = ((rex & 2) << 2) | ((rex & 32) >> 1);
        self.r = ((rex & 4) << 1) | ((rex & 64) >> 2);
    }
    #[inline(always)]
    fn apply_vex(&mut self, a: u8, payload: u8, long: bool, mode: u32) {
        if long && mode == 64 {
            self.x = (!a >> 3) & 8;
            self.b = (!a >> 2) & 8;
        }
        self.r = (!a >> 4) & 8;
        self.dst = (!payload >> 3) & 15;
        // Intel SDM 2A §2.3.5.6. For VEX3 outside long mode a source
        // uses only vvv, but reserved vvvv must still be 1111b. Keep
        // all four bits until the opcode tells us which check applies.
        self.vector_size = if payload & 4 != 0 { 32 } else { 16 };
        self.pp = payload & 3;
        // In two-byte VEX the high bit is inverted R and W is implicit zero.
        self.w = long && payload & 0x80 != 0;
    }
    #[inline(always)]
    fn apply_evex(&mut self, a: u8, b: u8, d: u8, mode: u32) {
        self.mods |= EVEX;
        self.ext = true;
        if mode == 64 {
            self.r = (!a >> 4) & 8 | (!a & 16);
            self.x = (!a >> 3) & 8;
            self.b = (!a >> 2) & 8;
            self.b |= (a & 8) << 1;
            self.x |= (!b & 4) << 2;
        }
        self.dst = (!b >> 3) & 15 | ((!d & 8) << 1);
        self.w = b & 0x80 != 0;
    }
    #[inline(always)]
    fn evex_selectors(&mut self, b: u8, d: u8) {
        self.pp = b & 3;
        self.mods |= u64::from(d & 7) << 16;
        if d & 0x80 != 0 {
            self.mods |= ZEROING
        }
    }
    #[inline(always)]
    fn evex_0f(&mut self, op: u16, p2: u8, register: bool) -> Result<()> {
        self.vector_size = evex::length(op as u8, self.pp, self.w, p2, register, &mut self.mods)?;
        if matches!(op, 0x310 | 0x311) && self.pp >= 2 && !register {
            if self.w != (self.pp == 3) {
                return Err(Error::Invalid);
            }
            self.pp |= 4;
        } else {
            self.pp = evex::group(op as u8, self.pp, self.w);
        }
        Ok(())
    }
    // Only the scalar move pair needs to inspect ModRM here. Other
    // opcodes in this map include instructions without a ModRM byte.
    #[inline(always)]
    fn vex_0f(&mut self, op: u16, modrm: impl FnOnce() -> Result<u8>) -> Result<()> {
        if matches!(op, 0x310 | 0x311) && self.pp >= 2 && modrm()? < 0xc0 {
            self.pp = 4 | (self.pp & 1);
            self.vector_size = 16;
        }
        Ok(())
    }
    #[inline(always)]
    fn sse_selector(&mut self, rep: u8) {
        self.vector_size = 16;
        self.pp = match rep {
            0xf3 => 2,
            0xf2 => 3,
            _ => u8::from(self.os),
        };
    }
}

fn knc_prefix(
    c: &mut Cursor<'_>,
    mut p: Prefix,
    map: u8,
    mvex: Option<u8>,
) -> Result<(Prefix, u16)> {
    c.fields.prefixes.len = c.pos as u8;
    c.fields.opcode = Span {
        offset: c.pos as u8,
        len: 1,
    };
    let byte = c.byte()?;
    let g = p.pp | (u8::from(p.w) << 2) | (u8::from(mvex.is_none()) << 3);
    let mr = if knc::grouped(byte, g, map) {
        c.peek()?
    } else {
        0
    };
    let d = mvex.unwrap_or(0);
    let f = knc::decode(map, byte, g, mr, d).ok_or(Error::Unsupported)?;
    p.mods |= knc::fields(f, &mut p.r, &mut p.dst, d);
    p.pp = f.g;
    p.apx_p2 = f.subop;
    p.vector_size = f.size;
    p.ext = true;
    if mvex.is_some() && c.peek()? >= 0xc0 {
        p.b |= p.x << 1;
    }
    Ok((p, f.op))
}

fn prefixes(c: &mut Cursor<'_>, profile: Profile) -> Result<(Prefix, u16)> {
    // Temporary map tag. F6 and F8 normalize to scalar keys below.
    const MAP7: u16 = 0x1000;
    let mode = profile.mode;
    let mut p = Prefix::default();
    let mut rep = 0;
    let mut rex = 0;
    loop {
        let b = c.peek()?;
        match b {
            0x64..=0x67 if profile.extensions_2 & EARLY_JCC != 0 => break,
            0x66 => p.os = true,
            0x67 => p.mods |= ADDR_OVERRIDE,
            // Consume F0 in place, including its effect on preceding REX bytes.
            // Delay checking LOCK until we know the destination and length.
            0xf0 | 0xf1 if b == 0xf0 || profile.extensions_2 & EARLY_LOCK != 0 => {
                if profile.options & STRICT_ENCODING == 0 {
                    p.structural_lock = true;
                } else {
                    p.mods |= LOCK;
                }
            }
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 => {
                // In long mode a later ignored segment need not erase
                // a preceding FS or GS. Retain the last effective override
                // for canonical encoding, and every byte for exact replay.
                let prev = (p.mods & SEGMENT_MASK) >> 8;
                if mode != 64 || matches!(b, 0x64 | 0x65) || !matches!(prev, 0x64 | 0x65) {
                    p.mods = (p.mods & !SEGMENT_MASK) | ((b as u64) << 8)
                }
            }
            0xf2 | 0xf3 => rep = b,
            0x40..=0x4f if mode == 64 => {
                rex = b;
                c.pos += 1;
                continue;
            }
            _ => break,
        }
        rex = 0;
        c.pos += 1;
    }
    let mut map = 0u16;
    let mut evex_vector = None;
    match c.peek()? {
        0x62 if profile.extensions_2 & EARLY_JCC != 0 => {}
        // 8F /0 is POP. XOP maps start at 8 so the encodings are disjoint
        // even in 16- and 32-bit modes (which ignore inverted R/X/B).
        0x8f if c.bytes.get(c.pos + 1).is_some_and(|b| b & 31 >= 8) => {
            c.byte()?;
            let a = c.byte()?;
            if rex != 0 || p.os || rep != 0 || p.mods & LOCK != 0 {
                return Err(Error::Invalid);
            }
            let payload = c.byte()?;
            if mode == 64 {
                p.r = (!a >> 4) & 8;
                p.x = (!a >> 3) & 8;
                p.b = (!a >> 2) & 8;
            }
            p.dst = (!payload >> 3) & 15;
            c.fields.prefixes.len = c.pos as u8;
            c.fields.opcode = Span {
                offset: c.pos as u8,
                len: 1,
            };
            let op = xop::key(a & 31, c.byte()?)?;
            (p.vector_size, p.pp) = xop::fields(op, mode, payload)?;
            if xop::grouped(op) {
                p.pp = (c.peek()? >> 3) & 7;
            }
            // A register form has no address size. Exact replay keeps 67
            // in the original bytes, while canonical encoding omits it.
            if p.mods & ADDR_OVERRIDE != 0 && c.peek()? >= 0xc0 {
                p.mods &= !ADDR_OVERRIDE;
            }
            return Ok((p, op));
        }
        // Outside long mode these bytes followed by a memory ModRM
        // are BOUND, LES or LDS, even after an operand-size prefix.
        0x62 | 0xc4 | 0xc5
            if mode != 64 && c.bytes.get(c.pos + 1).is_some_and(|b| b & 0xc0 != 0xc0) => {}
        0xc4 | 0xc5 => {
            let long = c.byte()? == 0xc4;
            let a = c.byte()?;
            if rex != 0 || p.os || rep != 0 || p.mods & LOCK != 0 {
                return Err(Error::Invalid);
            }
            let payload = if long {
                if !matches!(a & 31, 1..=3 | 5 | 7)
                    && !(profile.extensions_1 & KNC != 0 && a & 31 == 0)
                {
                    return Err(Error::Unsupported);
                }
                c.byte()?
            } else {
                a
            };
            p.apply_vex(a, payload, long, mode);
            map = match (long, a & 31) {
                (true, 2) => map38::VEX,
                (true, 3) => map3a::VEX,
                (true, 5) => amx::BASE,
                (true, 7) => MAP7,
                _ => 0x300,
            };
            if profile.extensions_1 & KNC != 0 {
                if payload & 4 != 0 {
                    p.mods |= knc::BAD_FIELD;
                }
                return knc_prefix(c, p, if long { a & 31 } else { 1 }, None);
            }
        }
        0xd5 if mode == 64 => {
            if rex != 0 {
                return Err(Error::Invalid);
            }
            c.pos += 1;
            rex = c.byte()?;
            p.mods |= REX2;
            if rex & 0x80 != 0 {
                map = 0x100
            }
        }
        0x62 => {
            c.pos += 1;
            let a = c.byte()?;
            if rex != 0 || p.os || rep != 0 || p.mods & LOCK != 0 {
                return Err(Error::Invalid);
            }
            if !matches!(a & 15, 1..=3 | 5 | 6) && !(mode == 64 && matches!(a & 7, 1..=7)) {
                return Err(Error::Unsupported);
            }
            let b = c.byte()?;
            let d = c.byte()?;
            if profile.extensions_1 & KNC != 0 {
                if b & 4 != 0 || !matches!(a & 15, 1..=3) {
                    return Err(Error::Unsupported);
                }
                p.r = (!a >> 4) & 8 | (!a & 16);
                p.x = (!a >> 3) & 8;
                p.b = (!a >> 2) & 8;
                p.dst = (!b >> 3) & 15 | ((!d & 8) << 1);
                p.w = b & 0x80 != 0;
                p.pp = b & 3;
                return knc_prefix(c, p, a & 15, Some(d));
            }
            p.apply_evex(a, b, d, mode);
            if matches!(a & 7, 1..=3 | 5 | 6) {
                if b & 4 == 0 {
                    // LLVM's YMM {sae} saturating conversions use U=0:
                    // VCVTTPS2[U]QQS (W0, 66) and, in LLVM 21's records,
                    // VCVTTPD2[U]DQS (W1, NP) and VCVTTPD2[U]QQS (W1, 66).
                    // Preserve that spelling only for this register layout.
                    // In memory forms U can still be an APX index bit.
                    if profile.options & STRICT_ENCODING == 0
                        && a & 15 == 5
                        && (mode == 64 || a == 0xf5)
                        && matches!(b, 0x79 | 0xf8 | 0xf9)
                        && d & 0x78 == 0x18
                        && satcvtds::contains(map56::M5 | u16::from(c.peek()?))
                        && c.peek_at(1)? >= 0xc0
                    {
                        p.x &= 15;
                        p.invalid_encoding = true;
                    } else if mode != 64 {
                        return Err(Error::Unsupported);
                    }
                }
                if mode != 64 && d & 8 == 0 {
                    return Err(Error::Invalid);
                }
                p.evex_selectors(b, d);
                map = match a & 7 {
                    2 => map38::VEX,
                    3 => map3a::VEX,
                    5 => map56::M5,
                    6 => map56::M6,
                    _ => 0x300,
                };
                evex_vector = Some(d);
            } else {
                if d & 0xe0 != 0 {
                    return Err(Error::Invalid);
                }
                p.pp = b & 3;
                p.os = p.pp == 1;
                if a & 7 == 7 {
                    map = MAP7;
                }
                // The opcode and ModRM group select the ND/NF or SCC layout.
                p.apx_p2 = d;
            }
        }
        _ => {}
    }
    if rex != 0 || p.mods & REX2 != 0 {
        p.apply_rex(rex);
    }
    c.fields.prefixes = Span {
        offset: 0,
        len: c.pos as u8,
    };
    let mut op = c.byte()? as u16;
    if map == 0 && profile.extensions_2 & EARLY_16 != 0 {
        if op == 0x0f && profile.extensions_2 & POP_CS != 0 {
            // No lookahead, including when a second dialect also uses 0F.
            if p.os || rep != 0 {
                return Err(Error::Invalid);
            }
            c.fields.opcode = Span {
                offset: (c.pos - 1) as u8,
                len: 1,
            };
            return Ok((p, op));
        }
        op = early::alias(profile.extensions_2, op);
    }
    if profile.extensions_1 & cyrix::EXTENSIONS != 0
        && map == 0
        && p.mods & APX_BITS == 0
        && matches!(op, 0x0f | 0xd9 | 0xdb | 0xdd..=0xdf)
        && let Some(kind) = cyrix::decode(profile, op as u8, c.peek()?)
    {
        if op == 0x0f {
            c.byte()?;
        }
        c.fields.opcode = Span {
            offset: (c.pos - 1) as u8,
            len: 1,
        };
        p.pp = kind as u8 >> 3;
        p.apx_p2 = kind as u8 & 7;
        p.vector_size = kind.size();
        return Ok((p, cyrix::OP));
    }
    if op == 0x0f && map == 0 && p.mods & APX_BITS == 0 {
        map = 0x100;
        op = c.byte()? as u16;
        if op == 0x36 {
            return Err(Error::Unsupported);
        }
        if matches!(op, 0x38 | 0x3a) {
            map = if op == 0x38 { map38::SSE } else { map3a::SSE };
            op = c.byte()? as u16;
        }
    }
    c.fields.opcode = Span {
        offset: (c.pos - 1) as u8,
        len: 1,
    };
    if map == MAP7 {
        let key = match op {
            0xf6 => msr::SYSTEM,
            0xf8 => msr::USER,
            _ => return Err(Error::Unsupported),
        };
        // Only /0 and Mod=11 are defined. VEX.L=0. The APX form
        // requires V4=1 with all other P2 fields zero and U=1.
        if mode != 64
            || !matches!(p.pp, msr::READ | msr::WRITE)
            || p.vector_size == 32
            || p.dst != 0
            || p.mods & EVEX != 0 && (p.apx_p2 != 8 || p.x & 16 != 0)
            || key == msr::USER && p.w
            || c.peek()? & 0xf8 != 0xc0
        {
            return Err(Error::Invalid);
        }
        return Ok((p, key));
    }
    op |= map;
    if evex_vector.is_none() && op == ace::INIT && p.w && p.pp == 3 {
        if mode != 64 || p.vector_size != 16 {
            return Err(Error::Invalid);
        }
        p.pp = 7;
        return Ok((p, op));
    }
    if map == amx::BASE || evex_vector.is_none() && amx::map2(op) {
        // Only FD and the historical F8/F9 are tile opcodes in VEX map 5.
        if map == amx::BASE && !matches!(op, 0xcf8 | 0xcf9 | 0xcfd) {
            return Err(Error::Unsupported);
        }
        if mode != 64 || p.w || p.vector_size != 16 {
            return Err(Error::Invalid);
        }
        return Ok((p, amx::BASE | (op & 255)));
    }
    if p.mods & REX2 != 0 {
        if op == 0xa1 {
            if p.w || p.os || rep != 0 || p.mods & (LOCK | ADDR_OVERRIDE) != 0 {
                if profile.options & STRICT_ENCODING != 0 {
                    return Err(Error::Invalid);
                }
                // APX rev. 7 §3.1.3.3 fixes the next eight bytes even
                // when W or a legacy prefix causes #UD. Keep 67 in the
                // raw prefix span. It selects no alternate address size.
                p.invalid_encoding = true;
                p.mods &= !ADDR_OVERRIDE;
            }
            return Ok((p, apx::JMPABS));
        }
        if apx::reserved_rex2(op) {
            return Err(Error::Invalid);
        }
    }
    if p.mods & EVEX != 0 && evex_vector.is_none() {
        op = apx::key(op);
        if op == 0x48a && p.w {
            return Err(Error::Invalid);
        }
        if !apx::custom(op) && p.pp > 1 {
            return Err(Error::Invalid);
        }
        return Ok((p, op));
    }
    if let Some(mut p2) = evex_vector {
        // The W0, LL=0 APX tile loads below reuse 4A/4B. ACE row
        // transfers use LL=2 and a register ModRM, never tile memory.
        let group = p.pp | (u8::from(p.w) << 2) | if op == ace::BSR { 0 } else { 8 };
        if !(op == 0x74a && !p.w && p2 == 8) && ace::lookup(op, group).is_some() {
            if mode != 64 || p2 & 0x87 != 0 {
                return Err(Error::Invalid);
            }
            if op == ace::TOP1 && p2 & 16 != 0 {
                // Embedded rounding replaces LL, with SAE implied.
                p.mods |= u64::from(1 + ((p2 >> 5) & 3)) << 21;
            } else if p2 & 0x70 != 0x40 {
                return Err(Error::Invalid);
            }
            if c.peek()? >= 0xc0 {
                if p.x & 16 != 0 {
                    return Err(Error::Invalid);
                }
                p.b = (p.b & 15) | (p.x << 1);
            }
            p.pp = group;
            p.vector_size = 64;
            return Ok((p, op));
        }
        // APX promotes only the tile-memory forms: map 2 49-4B, and the
        // historical AMX-TRANSPOSE pair loads in map 2 6E/6F and map 5
        // F8/F9. P0.B4 and P1.X4 extend addresses. No masking, NF, ND,
        // or compressed displacement is defined for these instructions.
        if matches!(op, 0x749..=0x74b | 0x76e | 0x76f | 0xef8 | 0xef9) {
            if mode != 64 || p.w || p2 != 8 || p.dst != 0 {
                return Err(Error::Invalid);
            }
            return Ok((p, amx::BASE | (op & 255)));
        }
        if mode == 64
            && let Some(key) = apx::promoted_key(op)
        {
            // These scalar extensions occupy the original VEX map and
            // use P2.NF instead of an AVX-512 writemask.
            if p2 & 0xf3 != 0 {
                return Err(Error::Invalid);
            }
            p.mods &= !MASK;
            if p2 & 4 != 0 {
                p.mods |= NF;
            }
            return Ok((p, key));
        }
        if !vector::is_vector(op) {
            return Err(Error::Unsupported);
        }
        // Scalar operands remain unambiguous despite a reserved LL field.
        // Intel 361050-004 ch. 8 gives COMX LL=00 even with register SAE,
        // and strict decoding keeps that rule. XED reads all six forms, and
        // LLVM the SS and SD ones, with LL ignored as for COMISS, so the
        // structural reader ignores it too. LL=3 without EVEX.b stays
        // reserved, as for every scalar form.
        if p2 & 0x60 != 0 && profile.options & STRICT_ENCODING == 0 {
            let comx = matches!(
                (op, p.pp, p.w),
                (0x32e | 0x32f | 0xe2e | 0xe2f, 2, false) | (0x32e | 0x32f, 3, true)
            );
            if p2 & 0x70 == 0x60
                && (comx || vector::scalar(op, if map38::contains(op) { 8 | p.pp } else { p.pp }))
            {
                p.invalid_encoding = true;
                p2 &= !0x60;
            } else if comx {
                p2 &= !0x60;
            }
        }
        let register = c.peek()? >= 0xc0;
        if register && p.x & 16 != 0 {
            return Err(Error::Invalid);
        }
        // Register r/m uses X3 for a vector's fifth bit but B4 for
        // a GPR. VSIB uses V4, leaving X4 unused.
        if register && !apx::vector_gpr_rm(op, p.pp) {
            p.b = (p.b & 15) | (p.x << 1);
        }
        if map2::vsib(op) {
            p.x &= 15;
        }
        if map1::contains(op) {
            p.pp = map1::group(op, p.pp, p.w, c.peek()?, mode)?;
            p.vector_size = map1::length(op, p.pp, p2, register, &mut p.mods)?;
            return Ok((p, op));
        }
        if map2::contains(op, 8 | p.pp) {
            p.pp = map2::group(op, p.pp, p.w);
            p.vector_size = map2::length(op, p2, register, &mut p.mods)?;
            return Ok((p, op));
        }
        if map56::contains(op) {
            p.pp = map56::group(op, p.pp, p.w, register, mode);
            if map56::reserved_sae(op, p.pp, p2, register) {
                if profile.options & STRICT_ENCODING != 0 {
                    return Err(Error::Invalid);
                }
                p.invalid_encoding = true;
            }
            p.vector_size = map56::length(op, p.pp, p2, register, &mut p.mods)?;
            return Ok((p, op));
        }
        if map == map3a::VEX {
            p.pp = map3a::group(op, p.pp, p.w, true, mode);
            let vl = map3a::length(op as u8, p.pp, p2, register, &mut p.mods)?;
            p.vector_size = map3a::size(op, p.pp, vl)?;
            return Ok((p, op));
        }
        if map == map38::VEX {
            if mode != 64 && op as u8 == 0x7c {
                p.w = false;
            }
            p.pp = map38::group(op as u8, p.pp, p.w, true);
            p.vector_size = map38::length(op as u8, p.pp, p2, register, &mut p.mods)?;
            return Ok((p, op));
        }
        p.evex_0f(op, p2, register)?;
    } else if map3a::contains(op) {
        if map == map3a::SSE {
            if p.os && rep != 0 && !(op == map3a::HRESET_OP && rep == 0xf3) {
                return Err(Error::Unsupported);
            }
            p.pp = match rep {
                0xf3 => 2,
                0xf2 => 3,
                _ => u8::from(p.os),
            };
            p.vector_size = 16;
        }
        p.pp = map3a::group(op, p.pp, p.w, false, mode);
        p.vector_size = map3a::size(op, p.pp, p.vector_size)?;
    } else if let Some(key) = apx::promoted_key(op) {
        // All scalar VEX forms require L=0. Outside long mode W cannot
        // widen a GPR but remains significant for KMOV mask/memory forms.
        if p.vector_size != 16 {
            return Err(Error::Invalid);
        }
        if mode != 64 && (key >= 0x5f2 || matches!(key, 0x592 | 0x593) && p.pp == 3) {
            p.w = false;
        }
        p.vector_size = 0;
        return Ok((p, key));
    } else if map == map38::VEX {
        p.pp = map38::group(op as u8, p.pp, p.w, false);
    } else if map == map38::SSE {
        if rep == 0xf3 && keylocker::opcode(op) {
            p.pp = 2;
            p.vector_size = if op >= 0x6fa { 4 } else { 16 };
            return Ok((p, op));
        }
        if (0x6c8..=0x6cd).contains(&op) && !p.os && rep == 0 {
            p.vector_size = 16;
            p.pp = 0;
            return Ok((p, op));
        }
        if !p.os && rep == 0 && mmx::map38(op) {
            p.vector_size = 8;
            return Ok((p, op));
        }
        if let Some((key, group)) = apx::legacy38_key(op as u8, p.os, rep) {
            if matches!(key, 0x460 | 0x461) && rep == 0xf3 {
                p.mods |= HINT_F3;
            }
            p.pp = group;
            return Ok((p, key));
        }
        if !p.os || rep != 0 {
            return Err(Error::Unsupported);
        }
        p.vector_size = 16;
        p.pp = 1;
    } else if map == 0x300 {
        if let Some(kind) = MaskOp::from_key(0x500 | (op & 255)) {
            // L=1 selects three mask registers. Two-operand forms
            // require L=0 and the reserved vvvv check below.
            if (p.vector_size == 32) != kind.three() {
                return Err(Error::Invalid);
            }
            p.vector_size = 0;
            return Ok((p, kind.key()));
        }
        if !vector::opcode(op as u8) && !simd0f::opcode(op as u8) {
            return Err(Error::Unsupported);
        }
        p.vex_0f(op, || c.peek())?;
    } else if (profile.extensions_1 & HISTORICAL != 0
        || matches!(op, 0x104 | 0x10a | 0x13f)
        || op == 0x1ae && p.os && rep == 0)
        && map == 0x100
        && p.mods & APX_BITS == 0
        && let Some((group, sub, size)) = historical::selector(
            profile,
            op as u8,
            p.os,
            rep,
            if matches!(op, 0x100 | 0x1ae) {
                c.peek()?
            } else {
                0
            },
        )
    {
        p.pp = group;
        p.apx_p2 = sub;
        p.vector_size = size;
        p.mods |= match rep {
            0xf2 => HINT_F2,
            0xf3 => HINT_F3,
            _ => 0,
        };
        return Ok((p, historical::KEY));
    } else if mpx::active(profile, op, p.mods)
        && let Some(group) = mpx::selector(op, c.peek()?, p.os, rep)
    {
        p.pp = group;
        // Intel SDM Vol. 1, table E-3. Long mode and register-only
        // forms ignore 67. Exact replay still retains the byte.
        if mode == 64 || c.peek()? >= 0xc0 {
            p.mods &= !ADDR_OVERRIDE;
        }
    } else if hints::opcode(op) {
        let (key, group, extra) = hints::decode(profile, op, c.peek()?, p.os, p.w, rep);
        p.mods |= extra;
        p.pp = group;
        op = key;
        if matches!(key, forms::ENDBR32 | forms::ENDBR64) || key == 0x11e && group == 7 {
            c.fields.modrm = Some(c.pos as u8);
            c.byte()?;
        }
    } else if map == 0x100
        && let Some(group) = mmx::group(op as u8, p.os, p.w, rep)
    {
        op = 0x200 | (op & 255);
        p.vector_size = 8;
        p.pp = if mmx::shift(op) {
            (c.peek()? >> 3) & 7
        } else {
            group
        };
        if p.mods & REX2 != 0 {
            // APX extends general-purpose fields and addressing, but
            // leaves XMM fields at four bits and MM slots at three.
            if matches!(op, 0x22a | 0x2d6) {
                p.r &= 15;
            }
            if matches!(op, 0x22c | 0x22d | 0x2d6) && c.peek()? >= 0xc0 {
                p.b &= 15;
            }
        }
    } else if op == 0x109 {
        p.pp = match rep {
            0xf3 if profile.extensions_1 & NO_WBNOINVD != 0 => {
                p.mods |= HINT_F3;
                forms::NONE
            }
            0xf3 => 2,
            0xf2 => 3,
            _ => forms::NONE,
        };
    } else if op == 0x137 && p.os {
        // GETSEC is NP 0F 37 in the Intel SDM. XED's pattern requires
        // no_refining_prefix (REP=0, OSZ=0) and iced marks it NP. Keep
        // the span and form structurally, unavailable for execution.
        if profile.options & STRICT_ENCODING != 0 {
            return Err(Error::Invalid);
        }
        p.invalid_encoding = true;
    } else if system::reg_move(op) {
        // ModRM.mod is ignored. Both REX2 register extensions matter
        // for CR and DR. Only the historical TR slot masks to three bits.
        p.pp = forms::NONE;
        if matches!(op, 0x120 | 0x122)
            && p.r == 0
            && profile.extensions & ALT_MOV_CR8 != 0
            && (p.structural_lock || p.mods & LOCK != 0)
        {
            p.mods &= !LOCK;
            p.structural_lock = false;
            // In long mode the canonical encoding uses REX.R.
            p.pp = if mode == 64 { forms::NONE } else { 1 };
            p.r = 8;
        }
    } else if op == 0x1ae
        && p.os
        && rep == 0xf3
        && c.peek()? & 0x38 == 0x20
        && profile.options & STRICT_ENCODING == 0
    {
        // PTWRITE uses the F3 selector and ignores operand-size selection
        // in the structural view. The extra 66 makes execution invalid.
        let (selector, address) =
            state::selector(op, c.peek()?, false, rep)?.ok_or(Error::Invalid)?;
        p.invalid_encoding = true;
        p.pp = selector;
        p.os = false;
        if !address {
            p.mods &= !ADDR_OVERRIDE;
        }
    } else if matches!(op, 0x1ae | 0x1c7)
        && let Some((selector, address)) = state::selector(op, c.peek()?, p.os, rep)?
    {
        p.pp = selector;
        if !address {
            p.mods &= !ADDR_OVERRIDE;
        }
    } else if map == 0x100 && simd0f::opcode(op as u8) {
        if matches!(op, 0x178 | 0x179) && !p.os && rep == 0 {
            return Ok((p, op)); // VMREAD and VMWRITE
        }
        p.pp = match rep {
            0xf3 => 2,
            0xf2 => 3,
            _ => u8::from(p.os),
        };
        p.vector_size = 16;
        op = 0x200 | (op & 255);
        if p.mods & REX2 != 0 {
            simd0f::extensions(op as u8, p.pp, c.peek()?, &mut p.r, &mut p.b);
        }
    } else if map == 0x100 && vector::opcode(op as u8) {
        // As for simd0f, F2/F3 takes precedence over a redundant 66.
        // The form lookup rejects unassigned selectors (e.g. F2 0F 6F).
        if p.mods & REX2 != 0 {
            p.r &= 15;
            if c.peek()? >= 0xc0 {
                p.b &= 15;
            }
        }
        p.sse_selector(rep);
        op = 0x200 | (op & 255);
    } else if op == 0x1b8 && rep != 0xf3 {
        if profile.options & STRICT_ENCODING != 0 {
            return Err(Error::Invalid);
        }
        // Only long mode rules out the historical JMPE immediate layout.
        // Keep the full POPCNT ModRM address and any wrong F2 prefix.
        if mode != 64 || p.mods & REX2 != 0 {
            return Err(Error::Unsupported);
        }
        op = forms::POP_COUNT;
        p.invalid_encoding = true;
        if rep == 0xf2 {
            p.mods |= HINT_F2;
        }
    } else if op == 0x101 && fixed01::applies(c.peek()?) {
        p.pp = fixed01::selector(profile, c.peek()?, p.os, rep, &mut p.mods)?;
    } else if op == 0x100
        || op == 0x101 && (c.peek()? < 0xc0 || matches!((c.peek()? >> 3) & 7, 4 | 6))
    {
        let group = (c.peek()? >> 3) & 7;
        if op == 0x100 && group == 6 && rep != 0xf2 {
            if profile.options & STRICT_ENCODING != 0 {
                return Err(Error::Invalid);
            }
            // Same ModRM layout as LKGS. In legacy modes leave selection
            // of the competing IA-64 transition to the JMPE dialect.
            if mode != 64 || rep != 0 || p.mods & REX2 != 0 {
                return Err(Error::Unsupported);
            }
            p.invalid_encoding = true;
        }
        if matches!((op, group), (0x100, 7)) || op == 0x101 && group == 5 && rep != 0xf3 {
            return Err(Error::Unsupported);
        }
    } else if op == 0x101 && (p.os || rep != 0) && matches!(c.peek()?, 0xd5 | 0xd6) {
        // XEND and XTEST are NP. Preserve the complete record in the
        // structural decoder. The form validator handles strict rejection.
        if p.os {
            p.mods |= HINT_66;
        }
        p.mods |= match rep {
            0xf2 => HINT_F2,
            0xf3 => HINT_F3,
            _ => 0,
        };
    } else if rep != 0 && (matches!(op, 0xe0..=0xe3) || strings::opcode(op)) {
        if profile.extensions_1 & P5_REP != 0 {
            // XED MODEP5 uses the first repeat prefix. On LOOPcc it
            // determines the condition even when the opcode disagrees.
            if let Some(first) = c.bytes[..c.fields.prefixes.len as usize]
                .iter()
                .find(|&&b| matches!(b, 0xf2 | 0xf3))
            {
                rep = *first;
            }
            if matches!(op, 0xe0 | 0xe1) {
                op = if rep == 0xf2 { 0xe0 } else { 0xe1 };
            }
        }
        p.mods |= if rep == 0xf2 { HINT_F2 } else { HINT_F3 };
    } else if rep != 0
        && matches!(op, 0xc6 | 0xc7)
        && profile.extensions_2 & EARLY_MOV_IMM == 0
        && c.peek()? == 0xf8
    {
        // These are not MOV stores. Redundant REP never indicates HLE.
    } else if rep != 0
        && (hints::scalar_repeat(op)
            || hints::hle_opcode(op)
            || matches!(op,0x91..=0x97 | 0xc0 | 0xc1 | 0xd0..=0xd3)
            || op == 0x90 && rep == 0xf2
            || padlock::opcode(op)
            || matches!(op, d3now::FEMMS | d3now::ESCAPE)
            || matches!(op, 0xc2 | 0xc3)
            || rep == 0xf2 && (hints::bnd_form(op, forms::NONE) || matches!(op, 0x1bc | 0x1bd)))
    {
        p.mods |= if rep == 0xf2 { HINT_F2 } else { HINT_F3 };
    } else if rep != 0 {
        if rep != 0xf3 {
            return Err(Error::Unsupported);
        }
        op = match op {
            // PAUSE ignores REX and the REX2 payload, including B3 and
            // B4. Ordinary 90 still selects an extended XCHG when B is set.
            0x90 if profile.extensions_1 & NO_PAUSE != 0 => {
                p.mods |= HINT_F3;
                op
            }
            0x90 => forms::PAUSE,
            0x1bc if profile.options & BMI1 != 0 => forms::TRAILING,
            0x1bd if profile.options & LZCNT != 0 => forms::LEADING,
            0x1bc | 0x1bd => {
                p.mods |= HINT_F3;
                op
            }
            0x1b8 => forms::POP_COUNT,
            _ => return Err(Error::Unsupported),
        }
    }
    if mode != 64 && op == 0x63 {
        op = forms::ARPL
    }
    if p.os
        && forms::short_relative(op)
        && (mode != 64 || !p.w && profile.options & AMD_BRANCHES != 0)
    {
        p.mods |= REL_IP_OVERRIDE
    }
    Ok((p, op))
}

/// Physical displacement length in 32- and 64-bit addressing, with
/// the encoded base selected from the SIB when present.
#[inline]
const fn disp_size(kind: u8, base: u8) -> u8 {
    match kind {
        0 if base == 5 => 4,
        1 => 1,
        2 => 4,
        _ => 0,
    }
}

fn memory_operand(
    c: &mut Cursor<'_>,
    p: &Prefix,
    modrm: u8,
    bits: u8,
    width: u16,
    tuple: u8,
    mode: u32,
) -> Result<Operand<'static>> {
    let kind = modrm >> 6;
    let rm = modrm & 7;
    debug_assert_ne!(kind, 3);
    if p.vsib_size != 0 && (bits == 16 || rm != 4) {
        return Err(Error::Invalid);
    }
    let mut m = Memory {
        width,
        scale: 1,
        ..Default::default()
    };
    let reg = |n| Register::field(n, bits / 8, true).id();
    let n;
    if bits == 16 {
        n = if kind == 0 && rm == 6 { 2 } else { kind };
        let pair = match rm {
            0 => (reg(3), reg(6)),
            1 => (reg(3), reg(7)),
            2 => (reg(5), reg(6)),
            3 => (reg(5), reg(7)),
            4 => (reg(6), 0),
            5 => (reg(7), 0),
            6 if kind == 0 => (0, 0),
            6 => (reg(5), 0),
            _ => (reg(3), 0),
        };
        (m.base, m.index) = pair;
    } else {
        let mut base = rm;
        if rm == 4 {
            c.fields.sib = Some(c.pos as u8);
            let sib = c.byte()?;
            base = sib & 7;
            let index = ((sib >> 3) & 7) + p.x;
            // Preserve explicit scale bits even when no index is selected.
            m.scale = 1 << (sib >> 6);
            if p.vsib_size != 0 {
                // In VSIB even index 4 is a vector register, and EVEX.V'
                // supplies its fifth bit in place of a source register.
                m.index = Register::field(index | (p.dst & 16), p.vsib_size, true).id();
            } else if index != 4 {
                m.index = reg(index);
            }
        }
        n = disp_size(kind, base);
        if kind == 0 && base == 5 {
            if rm != 4 && mode == 64 {
                m.target = Some(0)
            }
        } else {
            m.base = reg(base + p.b)
        }
    }
    if n != 0 {
        m.displacement = if n == 1 && tuple != 1 {
            c.signed(1, true)? * i64::from(tuple)
        } else if bits < 64 && m.base == 0 && m.index == 0 && m.target.is_none() {
            c.number(n, true)? as i64
        } else {
            c.signed(n, true)?
        };
    }
    Ok(Operand::Mem(m))
}

/// As [`decode`], with the byte spans of the encoding's fields.
pub fn decode_fields(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    final_input: bool,
) -> Result<(Instruction<'_>, Fields)> {
    check(profile)?;
    if profile.mode != 64 {
        return legacy_fields(profile, bytes, ip, final_input);
    }
    if bytes.len() < 16 {
        return other_fields(profile, bytes, ip, final_input);
    }
    if let Some(head) = compact::plain_full(&profile, bytes, final_input)? {
        return compact::expand_plain(&profile, bytes, ip, head);
    }
    extended_fields(profile, bytes, ip, final_input)
}

// 16- and 32-bit modes, with only the legacy readers in this frame.
#[inline(never)]
fn legacy_fields(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    final_input: bool,
) -> Result<(Instruction<'_>, Fields)> {
    if let Some(head) = compact::legacy_plain(&profile, bytes, final_input)? {
        return compact::expand_plain(&profile, bytes, ip, head);
    }
    extended_fields(profile, bytes, ip, final_input)
}

// Short long-mode inputs, separate from the complete window.
#[inline(never)]
fn other_fields(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    final_input: bool,
) -> Result<(Instruction<'_>, Fields)> {
    if let Some(head) = compact::plain(&profile, bytes, final_input)? {
        return compact::expand_plain(&profile, bytes, ip, head);
    }
    extended_fields(profile, bytes, ip, final_input)
}

#[inline(never)]
fn extended_fields(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    final_input: bool,
) -> Result<(Instruction<'_>, Fields)> {
    if let Some(head) = compact::apart(&profile, bytes) {
        return compact::expand_plain(&profile, bytes, ip, head);
    }
    if let Some(head) = compact::special(&profile, bytes, final_input)? {
        return compact::expand_plain(&profile, bytes, ip, head);
    }
    let mut slot = None;
    let (i, fields) = expanded(profile, bytes, ip, final_input, &mut slot)?;
    Ok((*i, fields))
}

// Both editable outputs share the same validated vector path. Scalar
// instructions and alternate encodings stay with their existing readers.
#[inline(always)]
fn expanded<'a, 's>(
    profile: Profile,
    bytes: &'a [u8],
    ip: u64,
    final_input: bool,
    slot: &'s mut Option<Instruction<'a>>,
) -> Result<(&'s mut Instruction<'a>, Fields)> {
    let (i, fields) = if profile.mode == 64
        && matches!(bytes.first(), Some(0xc5 | 0xc4 | 0x62 | 0x66 | 0xf2 | 0xf3))
        && let Some(fields) = compact::direct(&profile, bytes, ip, slot)
    {
        (slot.as_mut().expect("projected packed instruction"), fields)
    } else {
        decode_inner(profile, bytes, ip, final_input, slot)?
    };
    i.effects = effects::analyze(i, None);
    Ok((i, fields))
}

// Keep the full record in one private slot until all late validation passes.
// All projections share validation, including the operand-dependent checks.
fn decode_inner<'a, 's>(
    profile: Profile,
    bytes: &'a [u8],
    ip: u64,
    final_input: bool,
    slot: &'s mut Option<Instruction<'a>>,
) -> Result<(&'s mut Instruction<'a>, Fields)> {
    let mut c = Cursor {
        bytes,
        pos: 0,
        last: final_input,
        fields: Fields::default(),
    };
    let (mut p, raw) = prefixes(&mut c, profile)?;
    let mut op = forms::canonical(raw, p.b);
    // F2/F3 F8 with Mod=11 names user MSR registers. Memory
    // ModRM continues to select ENQCMD(S) in both encoding spaces.
    if op == 0x4f8 && matches!(p.pp, msr::READ | msr::WRITE) && c.peek()? >= 0xc0 {
        if p.mods & EVEX != 0 && p.w {
            return Err(Error::Invalid);
        }
        op = msr::REG;
    }
    let mut subop = u8::from(op == 0xd6 && profile.mode == 64);
    let g = if op < 0x100 {
        if matches!(op, 0xd8..=0xdf) {
            let mr = c.peek()?;
            subop = mr & 7;
            (mr >> 3) & 7 | (u8::from(mr >= 0xc0) << 3)
        } else if forms::grouped(op) {
            let mr = c.peek()?;
            let group = (mr >> 3) & 7;
            match (op, group) {
                // In the early dialect the reg field is ignored even on F8.
                (0xc6 | 0xc7, _) if profile.extensions_2 & EARLY_MOV_IMM != 0 => 0,
                (0xff, 7) if !p.os && profile.extensions_2 & EARLY_PUSH != 0 => 6,
                // Keep the 8086 shapes for unassigned selectors. A modern
                // C6/C7 F8 still goes through the RTM path. No inference
                // about APX opcode extensions follows from these aliases.
                (0xc6 | 0xc7, 1..=7) | (0xff, 7)
                    if (op == 0xff || mr != 0xf8) && p.mods & APX_BITS == 0 =>
                {
                    if profile.options & STRICT_ENCODING != 0 {
                        return Err(Error::Invalid);
                    }
                    p.invalid_encoding = true;
                    if op == 0xff { 6 } else { 0 }
                }
                _ => group,
            }
        } else {
            forms::NONE
        }
    } else if msr::contains(op) {
        p.pp
    } else if knc::contains(op) || op == historical::KEY || op == cyrix::OP {
        subop = p.apx_p2;
        p.pp
    } else if amx::contains(op) {
        if op == 0xc49 && p.pp == 0 && c.peek()? >= 0xc0 {
            subop = 1;
        }
        p.pp
    } else if padlock::opcode(op) {
        let mr = c.peek()?;
        // Other historical interpretations of this map have real r/m
        // operands. Do not truncate their address to a PadLock selector.
        if mr < 0xc0 {
            return Err(Error::Unsupported);
        }
        if op == 0x1a6 && mr == 0xc0 && p.mods & HINT_F2 != 0 {
            padlock::SM2_GROUP
        } else {
            (mr >> 3) & 7
        }
    } else if op == 0x109 || system::reg_move(op) {
        p.pp
    } else if op == 0x1ff && profile.extensions & SHORT_UD0 != 0 {
        0
    } else if op == d3now::ESCAPE {
        // All 3DNow! selectors share one ModRM and memory recipe.
        0
    } else if hints::opcode(op) {
        if profile.extensions_1 & FORCE_RESERVED_NOP != 0 {
            subop = hints::FORCED;
        } else if op == 0x10d && (2..=7).contains(&p.pp) && profile.options & AMD_PREFETCH != 0 {
            subop = 1;
        }
        p.pp
    } else if apx::scalar_vex(op) {
        apx::promoted_group(op, p.pp, p.w, c.peek()?)?
    } else if apx::legacy38(op, p.mods) {
        p.pp
    } else if apx::custom(op) && op != apx::JMPABS {
        apx::group(op, p.pp, p.apx_p2)?
    } else if matches!(op, 0x1ae | 0x1c7) {
        let group = (c.peek()? >> 3) & 7;
        if state::contains(op, group) {
            subop = p.pp;
        }
        group
    } else if op == 0x101 && fixed01::applies(c.peek()?) {
        subop = p.pp & 7;
        8 | (p.pp >> 3)
    } else if op == 0x100
        || op == 0x101 && (c.peek()? < 0xc0 || matches!((c.peek()? >> 3) & 7, 4 | 6))
    {
        (c.peek()? >> 3) & 7
    } else if op == 0x101 {
        let mr = c.peek()?;
        if !matches!(mr, 0xd5 | 0xd6) {
            return Err(Error::Unsupported);
        }
        subop = mr & 7;
        2
    } else if p.vector_size != 0 && simd0f::contains(op, p.pp, p.vector_size) {
        let mr = c.peek()?;
        (p.pp, p.vector_size, subop) =
            simd0f::fields(op, p.pp, p.w, p.vector_size, mr, profile.mode)?;
        if mr >= 0xc0 && !matches!(op, 0x2f7 | 0x3f7) {
            p.mods &= !ADDR_OVERRIDE;
        }
        p.pp
    } else if p.vector_size != 0 {
        if op == 0x6dc && p.pp == 2 {
            subop = u8::from(c.peek()? >= 0xc0);
        } else if op == 0x6d8 || map1::shift(op) || map2::prefetch(op) {
            subop = (c.peek()? >> 3) & 7;
        }
        p.pp
    } else if forms::grouped(op) {
        (c.peek()? >> 3) & 7
    } else {
        forms::NONE
    };
    let pair = forms::stack_pair(op, g, p.mods);
    let compare = conditional::applies(op, g, p.mods);
    if apx::scalar_vex(op) {
        if p.x & 16 != 0 && c.peek()? >= 0xc0 {
            return Err(Error::Invalid);
        }
    } else if p.mods & EVEX != 0 && p.vector_size == 0 {
        let d = p.apx_p2;
        if p.x & 16 != 0 && c.peek()? >= 0xc0 {
            return Err(Error::Invalid);
        }
        if compare {
            if d & 16 != 0 || (p.x & 16 != 0 && c.peek()? >= 0xc0) {
                return Err(Error::Invalid);
            }
            // DFV is stored directly in P1, unlike an inverted V register.
            p.mods |= u64::from(d & 15) << 28 | u64::from(!p.dst & 15) << 32;
        } else if pair {
            // APX-EVEX-PP2 uses ND=1 to enable V as a register field. Neither
            // operand is an additional ALU destination. U=1, pp=0, Mod=3.
            if d & 0x17 != 0x10 || p.x & 16 != 0 || p.os || c.peek()? < 0xc0 {
                return Err(Error::Invalid);
            }
        } else {
            let upper = apx::upper(op, g);
            if d & 3 != 0 || ((d & 16 == 0 || upper) && p.dst != 0) {
                return Err(Error::Invalid);
            }
            if d & 16 != 0 {
                p.mods |= if upper { ZU } else { NDD };
            }
            if d & 4 != 0 && !apx::move_cc(op, g) {
                p.mods |= NF;
            }
        }
    }
    if p.w && (pair || (p.mods & REX2 != 0 && matches!(op, 0x50 | 0x58))) {
        p.mods |= PPX;
    }
    let addr = address_bits(profile, p.mods);
    // Only the structural U=0 register case has this combination.
    // Keep SAE in the record but validate the ordinary YMM form without
    // it. Builders and strict decoding still require ZMM for packed SAE.
    let ymm_sae = p.invalid_encoding && matches!(g, 1 | 4 | 5) && satcvtds::contains(op);
    let size = if ymm_sae {
        32
    } else if msr::contains(op) {
        8
    } else if amx::contains(op) || op == ace::INIT {
        0
    } else if xop::contains(op) || knc::contains(op) || op == historical::KEY || op == cyrix::OP {
        p.vector_size
    } else if descriptor::contains(op, g, subop) {
        descriptor::size(profile, op, g, p.os, p.w)
    } else if state::contains(op, g) {
        state::size(profile, op, g, subop, p.os, p.w, addr)
    } else if fixed01::contains(op, g) {
        fixed01::size(g, subop, addr)?
    } else if padlock::opcode(op) {
        addr / 8
    } else if matches!(op, d3now::FEMMS | d3now::ESCAPE) {
        8
    } else if apx::legacy38(op, p.mods) {
        apx::legacy38_size(op, g, profile.mode, p.os, p.w, addr)
    } else if apx::custom(op) {
        apx::size(op, g, p.pp, p.w, addr)
    } else if p.vector_size != 0 {
        if !map1::contains(op) && vector::scalar(op, if map38::contains(op) { g } else { g & 3 }) {
            16
        } else {
            p.vector_size
        }
    } else {
        forms::profile_size(profile, op, g, p.os, p.w)
    };
    let mut f = forms::form(op, g, size, addr, p.mods, subop)?;
    p.vsib_size = knc::index_size(f);
    let structural = profile.options & STRICT_ENCODING == 0;
    let missing_vsib =
        structural && p.vsib_size != 0 && c.peek()? < 0xc0 && (addr == 16 || c.peek()? & 7 != 4);
    if missing_vsib {
        // Retain the actual address bytes, including ordinary 16-bit
        // base/index pairs. Never invent a SIB byte or vector index.
        p.invalid_encoding = true;
        p.vsib_size = 0;
    }
    let validation_mods = if ymm_sae {
        p.mods & !ROUNDING
    } else if missing_vsib && addr == 16 {
        p.mods ^ ADDR_OVERRIDE
    } else if p.invalid_encoding && op == forms::POP_COUNT {
        p.mods & !HINT_F2
    } else {
        p.mods
    };
    if let Err(e) = f.validate(profile, validation_mods) {
        if !structural {
            return Err(e);
        }
        // Validate the assigned layout without the offending bit. Keep
        // the original bits for the operand reader and the returned form.
        let forbidden =
            if validation_mods & (EVEX | ZEROING) == EVEX | ZEROING && f.is_evex_vector() {
                // EVEX.z never selects the opcode, tuple or vector length.
                ZEROING
            } else if validation_mods & REX2 != 0 && state::xstate_area(f) {
                // APX rev. 9 p. 23. These memory forms still carry a full
                // ModRM address and W distinguishes the two pointer layouts.
                REX2
            } else {
                return Err(e);
            };
        if f.validate(profile, validation_mods & !forbidden).is_err() {
            return Err(e);
        }
        p.invalid_encoding = true;
    }
    if p.dst != 0
        && (vector::vex(op)
            || apx::scalar_vex(op)
            || xop::contains(op)
            || amx::contains(op)
            || op >= 0x300 && simd0f::applies(f))
        && !f
            .slots
            .iter()
            .any(|slot| matches!(slot, Slot::VSource | Slot::VMask | Slot::VTile))
        && !(map2::vsib(op) && p.dst == 16)
    {
        return Err(Error::Invalid);
    }
    // CCMP/CTEST byte forms ignore W. On scalable forms W takes priority over pp=66.
    if p.mods & EVEX != 0 && size == 1 && p.os {
        return Err(Error::Invalid);
    }
    let i = slot.insert(f.new_instruction(profile, p.mods));
    let mr = if f.modrm() {
        c.fields.modrm = Some(c.pos as u8);
        c.byte()?
    } else {
        0
    };
    let missing_tile_sib =
        amx::contains(op) && f.slots.contains(&Slot::Rm(0)) && mr < 0xc0 && mr & 7 != 4;
    if ace::lookup(op, g).is_some()
        && let Err(e) = ace::fields(f, mr, p.r, p.b)
    {
        // As with AMX, retain the boundary of an out-of-bank tile or
        // BSR number in structural mode. Never reinterpret memory as a tile.
        if !structural || ace::fields(f, mr, 0, 0).is_err() {
            return Err(e);
        }
        p.invalid_encoding = true;
    }
    if amx::contains(op)
        && let Err(e) = amx::check_fields(f, mr, p.r, p.b, p.dst)
    {
        // Only relax out-of-bank numbers and a missing SIB. A register
        // operation must still have mod=11 and a memory operation must not.
        if !structural || !missing_tile_sib && amx::check_fields(f, mr, 0, 0, p.dst & 7).is_err() {
            return Err(e);
        }
        p.invalid_encoding = true;
        p.dst &= 7;
    }
    let bad_cyrix = op == cyrix::OP && cyrix::check_modrm(f, mr).is_err();
    if bad_cyrix {
        // The selected Cyrix opcode fixes the slots independently of
        // the reserved reg field. Still consume the actual SIB and disp.
        if !structural {
            return Err(Error::Invalid);
        }
        p.invalid_encoding = true;
    }
    if rtm::fixed_modrm(op, g, subop).is_some_and(|byte| mr != byte) {
        return Err(Error::Unsupported);
    }
    if op == map3a::HRESET_OP && mr != 0xc0
        || op == 0x912 && mr < 0xc0
        || (op == 0x1c7 && g == 1 || far::indirect(op, g))
            && mr >= 0xc0
            && profile.options & STRICT_ENCODING != 0
    {
        return Err(Error::Invalid);
    }
    let start = usize::from(p.mods & NDD != 0);
    if start == 1 {
        i.operands[0] = Register::field(p.dst, size, true).operand()
    }
    for (out, slot) in i.operands[start..].iter_mut().zip(f.slots) {
        *out = match slot {
            Slot::StringMem(index) => strings::memory(index, addr, size),
            Slot::Xlat => strings::xlat(addr),
            Slot::Empty => break,
            Slot::Reg(n) => Register::field(((mr >> 3) & 7) + p.r, n, p.ext).operand(),
            Slot::Bnd => Register::bnd(((mr >> 3) & 7) + p.r)?.operand(),
            Slot::System => {
                let idx = ((mr >> 3) & 7) + p.r;
                let bits = u16::from(size) * 8;
                (if op >= 0x124 {
                    Register::tr(idx & 7)
                } else if op & 1 == 0 {
                    Register::cr(idx, bits)
                } else {
                    Register::dr(idx, bits)
                })?
                .operand()
            }
            Slot::Segment => {
                let mask = if profile.extensions_2 & EARLY_SEGMENT != 0 && matches!(op, 0x8c | 0x8e)
                {
                    3
                } else {
                    7
                };
                Register(Register::ES.id() + u16::from((mr >> 3) & mask)).operand()
            }
            Slot::Stack => Register::st(mr & 7)?.operand(),
            Slot::Tile => Register::tmm((mr >> 3) & if amx::pair(op) { 6 } else { 7 })?.operand(),
            Slot::RmTile => Register::tmm(mr & 7)?.operand(),
            Slot::VTile => Register::tmm(p.dst)?.operand(),
            Slot::Mmx => Register::mm((mr >> 3) & 7)?.operand(),
            Slot::RmMmx if mr >= 0xc0 => Register::mm(mr & 7)?.operand(),
            Slot::RmMmx => memory_operand(
                &mut c,
                &p,
                mr,
                addr,
                u16::from(f.memory_size(8, p.mods)) * 8,
                1,
                profile.mode,
            )?,
            Slot::RmMask => {
                // ModRM.rm names k0..k7, EVEX.B and X are ignored.
                if mr < 0xc0 {
                    return Err(Error::Invalid);
                }
                Register::opmask(mr & 7)?.operand()
            }
            Slot::Mask => {
                if p.r != 0 {
                    return Err(Error::Invalid);
                }
                Register::opmask((mr >> 3) & 7)?.operand()
            }
            Slot::VMask => {
                let index = if profile.mode == 64 { p.dst } else { p.dst & 7 };
                Register::opmask(index)
                    .map_err(|_| Error::Invalid)?
                    .operand()
            }
            Slot::VSource => Register::field(
                if profile.mode == 64 { p.dst } else { p.dst & 7 },
                map38::source_size(f),
                true,
            )
            .operand(),
            Slot::Absolute => Operand::Mem(Memory {
                scale: 1,
                width: u16::from(size) * 8,
                displacement: c.number(addr / 8, true)? as i64,
                ..Memory::default()
            }),
            Slot::AbsoluteTarget => Operand::Target(c.number(8, false)?),
            Slot::FarPointer => {
                let offset = c.number(size, false)?;
                let selector = c.number(2, false)?;
                Operand::Imm(offset | selector << (size * 8))
            }
            Slot::Rm(_) if mr >= 0xc0 && mpx::kind(op, g) == Some(MpxOp::Bndmov) => {
                Register::bnd((mr & 7) + p.b)?.operand()
            }
            // Cyrix SMM descriptor transfers have no 80-bit register bank.
            // Preserve the reserved r/m selector without inventing a GPR.
            Slot::Rm(10) if bad_cyrix && mr >= 0xc0 => Operand::Index(u32::from(mr & 7)),
            Slot::Rm(n) if mr >= 0xc0 || system::reg_move(op) => {
                if p.vsib_size != 0 {
                    return Err(Error::Invalid);
                }
                Register::field((mr & 7) + p.b, n, p.ext).operand()
            }
            Slot::Rm(n) => {
                let size = f.memory_size(n, p.mods);
                let mut operand = memory_operand(
                    &mut c,
                    &p,
                    mr,
                    addr,
                    f.memory_bits(size),
                    f.disp8_scale(size),
                    profile.mode,
                )?;
                if n == 0
                    && mpx::kind(op, g).is_some_and(MpxOp::uses_mib)
                    && let Operand::Mem(m) = &mut operand
                {
                    m.scale = 1;
                }
                operand
            }
            Slot::Embedded => Register::field((raw & 7) as u8 + p.b, size, p.ext).operand(),
            Slot::Fixed(r) => r.operand(),
            Slot::One => Operand::Imm(1),
            Slot::Signed(n) => Operand::Signed(c.signed(n, false)?),
            Slot::Unsigned(n) => Operand::Imm(c.number(n, false)?),
            Slot::Relative(n) => {
                let d = c.signed(n, false)?;
                Operand::Target(wrap(
                    ip.wrapping_add(c.pos as u64).wrapping_add_signed(d),
                    rtm::target_bits(profile, op, g, n, p.mods),
                ))
            }
        }
    }
    if op == d3now::ESCAPE {
        f = d3now::finish(i, c.byte()?)?;
    } else if map1::tail(op) || knc::tail(f) || (op == 0x278 && g == 3) {
        i.operands[3] = Operand::Imm(c.number(1, false)?);
    } else if map3a::contains(op) || xop::tail(op) {
        map3a::tail(f, i, c.number(1, false)? as u8);
    }
    if let Err(e) = f.check_memory(profile, i.operands(), p.mods) {
        let store_zero = f.is_evex_vector()
            && p.mods & ZEROING != 0
            && matches!(i.operands[0], Operand::Mem(_))
            && f.check_memory(profile, i.operands(), p.mods & !ZEROING)
                .is_ok();
        let overlap = e == Error::Invalid
            && (map56::overlap(op, i.operands()) || map2::overlap(op, i.operands()))
            && evex::check_memory(i.operands(), p.mods).is_ok();
        // A missing SIB can result in an ordinary IP-relative memory
        // operand, or no index at all. Keep the actual address in either case.
        let missing_index = missing_vsib
            && matches!(i.operands(),[Operand::Reg(_),Operand::Mem(m),..] if m.index==0)
            || missing_tile_sib
                && i.operands()
                    .iter()
                    .any(|a| matches!(a,Operand::Mem(m) if m.target.is_some()));
        let odd_pair = e == Error::Invalid && ace::invalid_pair(f, i.operands());
        if !structural || !(store_zero || overlap || missing_index || odd_pair || bad_cyrix) {
            return Err(e);
        }
        p.invalid_encoding = true;
    }
    // Only mod=00, r/m=101 in long mode can encode a PC-relative
    // memory operand. Its base includes any trailing immediate.
    if profile.mode == 64 && mr & 0xc7 == 5 {
        for arg in &mut i.operands {
            if let Operand::Mem(m) = arg
                && m.target.is_some()
            {
                m.target = Some(wrap(
                    ip.wrapping_add(c.pos as u64)
                        .wrapping_add_signed(m.displacement),
                    addr,
                ));
            }
        }
    }
    i.ip = ip;
    i.advance = c.pos as u64;
    i.bytes = &bytes[..c.pos];
    i.opcode_offset = c.fields.opcode.offset as usize;
    if p.invalid_encoding {
        i.modifiers |= INVALID_ENCODING;
    }
    if p.structural_lock {
        i.modifiers |= LOCK;
        if f.validate(profile, i.modifiers).is_err()
            || f.check_memory(profile, i.operands(), i.modifiers).is_err()
        {
            i.modifiers |= INVALID_LOCK;
        }
    }
    if profile.options & STRICT_ENCODING != 0
        && (segments::invalid_operand(profile, op, i.operands())
            || knc::contains(op) && knc::invalid(i)
            || mpx::kind(op, g).is_some_and(|k| mpx::invalid_operand(k, i))
            || apx::movbe_register(op, i)
            || system::invalid_operand(op, i.operands())
            || map38::overlap(op, i.operands())
            || amx::overlap(op, i.operands())
            || !generation::allows(f, i))
    {
        return Err(Error::Invalid);
    }
    i.available = i.modifiers & (INVALID_LOCK | INVALID_ENCODING) == 0 && forms::available(f, i);
    Ok((i, c.fields))
}

/// Decode one index entry without computing register or flag effects.
/// The byte position is supplied by the stream owner. This uses exactly
/// the same decoding, feature checks and structural policies as `decode`.
#[inline]
pub fn decode_summary(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    position: usize,
    final_input: bool,
) -> Result<varcha_core::Summary> {
    CompactDecoder::new(profile)?.summary_at(bytes, ip, position, final_input)
}

/// Decode one instruction at `ip` from the start of `bytes` into the
/// editable record with its effects. x86 keeps no decoder state and
/// returns `state` unchanged. When `final_input` is false a cut
/// instruction returns [`Error::NeedMore`](varcha_core::Error::NeedMore)
/// with the missing byte count, otherwise
/// [`Error::Truncated`](varcha_core::Error::Truncated); an invalid profile
/// returns [`Error::Profile`](varcha_core::Error::Profile).
#[inline]
pub fn decode(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    check(profile)?;
    if profile.mode != 64 {
        return legacy(profile, bytes, ip, state, final_input);
    }
    if bytes.len() < 16 {
        return other(profile, bytes, ip, state, final_input);
    }
    if let Some(head) = compact::plain_full(&profile, bytes, final_input)? {
        return compact::expand_state(&profile, bytes, ip, head, state);
    }
    extended(profile, bytes, ip, state, final_input)
}

// 16- and 32-bit modes, with only the legacy readers in this frame.
#[inline(never)]
fn legacy(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    if let Some(head) = compact::legacy_plain(&profile, bytes, final_input)? {
        return compact::expand_state(&profile, bytes, ip, head, state);
    }
    extended(profile, bytes, ip, state, final_input)
}

// Short long-mode inputs, separate from the complete window.
#[inline(never)]
fn other(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    if let Some(head) = compact::plain(&profile, bytes, final_input)? {
        return compact::expand_state(&profile, bytes, ip, head, state);
    }
    extended(profile, bytes, ip, state, final_input)
}

#[inline(never)]
fn extended(
    profile: Profile,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_input: bool,
) -> Result<(Instruction<'_>, State)> {
    if let Some(head) = compact::apart(&profile, bytes) {
        return compact::expand_state(&profile, bytes, ip, head, state);
    }
    if let Some(head) = compact::special(&profile, bytes, final_input)? {
        return compact::expand_state(&profile, bytes, ip, head, state);
    }
    let mut slot = None;
    let (i, _) = expanded(profile, bytes, ip, final_input, &mut slot)?;
    Ok((*i, state))
}
