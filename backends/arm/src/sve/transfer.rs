use super::*;

/// Query and encode scalable address units separately from fixed byte offsets.
#[derive(Clone, Copy)]
pub(super) struct Access {
    scalar: bool,
    size: u8,
    divisor: u8,
    count: u8,
    first_fault: bool,
    signed_load: bool,
    non_temporal: bool,
    replicate_bytes: u8,
}
impl Access {
    #[inline]
    pub(super) fn indexed(self) -> bool {
        self.scalar
    }
    #[cfg(feature = "format")]
    pub(super) fn vl_scaled(self) -> bool {
        self.replicate_bytes == 0
    }
    #[inline]
    pub(super) fn mask(self) -> u32 {
        if self.size == WHOLE {
            0x003f_1fe0
        } else if self.scalar {
            0x001f_03e0
        } else if self.count == 0 || (1..=8).contains(&self.replicate_bytes) {
            0x003f_03e0
        } else {
            0x000f_03e0
        }
    }
    pub(super) fn describe(self, out: &mut Info) {
        out.first_fault = self.first_fault;
        out.signed_load = self.signed_load;
        out.non_temporal |= self.non_temporal;
        out.replicate_bytes = self.replicate_bytes;
        out.divisor = self.divisor;
        out.address = if self.scalar {
            Address::Scalar
        } else if self.replicate_bytes != 0 {
            Address::Immediate
        } else {
            Address::Scaled
        };
        out.memory_bits = bits(self.size);
        out.registers = self.count;
    }
    pub(super) fn get(self, w: u32) -> Memory {
        let mut m = memory(a64::gp(w >> 5 & 31, true, true), 0, bits(self.size));
        if self.scalar {
            m.index = a64::gp(w >> 16 & 31, true, false);
            m.scale = 1 << self.size;
        } else if self.size == WHOLE {
            m.displacement = sign((w >> 16 << 3) | (w >> 10 & 7), 9);
        } else {
            m.displacement = match (self.count, self.replicate_bytes) {
                (0, _) => sign(w >> 16, 6), // PRF, MUL VL
                (_, 0) => sign(w >> 16, 4) * i64::from(self.count),
                (_, n @ 1..=8) => i64::from((w >> 16) & 63) * i64::from(n),
                (_, n) => sign(w >> 16, 4) * i64::from(n),
            };
        }
        m
    }
    #[cfg(feature = "encode")]
    pub(super) fn put(self, m: Memory) -> Result<u32> {
        let base = r(Reg(m.base))? << 5;
        let off = if self.scalar {
            if m.index == XZR && !self.first_fault {
                return Err(Error::Operand);
            }
            r(Reg(m.index))? << 16
        } else if self.size == WHOLE {
            let d = offset(m.displacement, 0, 9)?;
            (d >> 3 << 16) | (d & 7) << 10
        } else if self.count == 0 {
            offset(m.displacement, 0, 6)? << 16
        } else if self.replicate_bytes != 0 {
            let width = i64::from(self.replicate_bytes);
            if m.displacement % width != 0 {
                return Err(Error::Alignment);
            }
            let d = m.displacement / width;
            let immediate = if width <= 8 {
                if !(0..=63).contains(&d) {
                    return Err(Error::Range);
                }
                d as u32
            } else {
                offset(d, 0, 4)?
            };
            immediate << 16
        } else {
            let count = i64::from(self.count);
            if m.displacement % count != 0 {
                return Err(Error::Alignment);
            }
            offset(m.displacement / count, 0, 4)? << 16
        };
        let w = base | off;
        if self.get(w) != m {
            return Err(Error::Operand);
        }
        Ok(w)
    }
}

pub(super) fn lookup(w: u32) -> Option<Form> {
    let load = w >> 30 & 1 == 0;
    let whole = w & 0xffc0_e000;
    if matches!(whole, 0x8580_0000 | 0x8580_4000 | 0xe580_0000 | 0xe580_4000) {
        let predicate = w & 0x4000 == 0;
        if predicate && w & 16 != 0 {
            return None;
        }
        let addr = Access {
            scalar: false,
            size: WHOLE,
            divisor: if predicate { 8 } else { 1 },
            count: 1,
            first_fault: false,
            signed_load: false,
            non_temporal: false,
            replicate_bytes: 0,
        };
        let reg = if predicate {
            PredReg(WHOLE, 0)
        } else {
            VecReg(WHOLE, 0)
        };
        return Some(
            form(
                if load { "ldr" } else { "str" },
                [reg, Addressing(addr), End, End],
                if load { 2 } else { 1 },
            )
            .writes(if load { 1 } else { 2 })
            .streaming(SME, 0),
        );
    }
    if let Some(f) = more(w) {
        return Some(f);
    }
    let kind = w & 0xfe00_e000;
    let scalar = matches!(
        kind,
        0xa400_4000 | 0xe400_4000 | 0xa400_c000 | 0xe400_6000 | 0xa400_6000
    );
    let first = kind == 0xa400_6000;
    if scalar && !first && w >> 16 & 31 == 31 {
        return None;
    }
    let nf = kind == 0xa400_a000 && w & 0x0010_0000 != 0;
    let group = matches!(kind, 0xa400_c000 | 0xe400_6000 | 0xa400_e000)
        || (kind == 0xe400_e000 && w & 0x0010_0000 != 0);
    let high = (w >> 23 & 3) as u8;
    let low = (w >> 21 & 3) as u8;
    let (name, count, size, elem) = if group {
        if !scalar && load && w & 0x0010_0000 != 0 {
            return None;
        }
        let name = (&[
            ["ldnt1b", "ldnt1h", "ldnt1w", "ldnt1d"],
            ["ld2b", "ld2h", "ld2w", "ld2d"],
            ["ld3b", "ld3h", "ld3w", "ld3d"],
            ["ld4b", "ld4h", "ld4w", "ld4d"],
            ["stnt1b", "stnt1h", "stnt1w", "stnt1d"],
            ["st2b", "st2h", "st2w", "st2d"],
            ["st3b", "st3h", "st3w", "st3d"],
            ["st4b", "st4h", "st4w", "st4d"],
        ])[usize::from(low) + if load { 0 } else { 4 }][usize::from(high)];
        (name, low + 1, high, high)
    } else {
        if !matches!(
            kind,
            0xa400_a000 | 0xa400_4000 | 0xa400_6000 | 0xe400_e000 | 0xe400_4000
        ) {
            return None;
        }
        let signed = high > low;
        if !load && signed {
            return None;
        }
        let (size, elem) = if signed {
            (3 - high, 3 - low)
        } else {
            (high, low)
        };
        let name = if !load {
            (&["st1b", "st1h", "st1w", "st1d"])[usize::from(size)]
        } else {
            (&[
                ["ld1b", "ld1h", "ld1w", "ld1d", "ld1sb", "ld1sh", "ld1sw"],
                [
                    "ldnf1b", "ldnf1h", "ldnf1w", "ldnf1d", "ldnf1sb", "ldnf1sh", "ldnf1sw",
                ],
                [
                    "ldff1b", "ldff1h", "ldff1w", "ldff1d", "ldff1sb", "ldff1sh", "ldff1sw",
                ],
            ])[if first { 2 } else { usize::from(nf) }]
                [usize::from(size) + if signed { 4 } else { 0 }]
        };
        (name, 1, size, elem)
    };
    let addr = Addressing(Access {
        scalar,
        size,
        divisor: 1 << (elem - size),
        count,
        first_fault: first,
        signed_load: load && !group && high > low,
        non_temporal: group && count == 1,
        replicate_bytes: 0,
    });
    let pg = Pg(if load { Policy::Zero } else { Policy::Filter }, 10, 3);
    let zd = VecReg(elem, 0);
    let f = if count > 1 {
        form(name, [zd, List(count), pg, addr], if load { 12 } else { 5 }).writes(if load {
            1
        } else {
            8
        })
    } else {
        // A suppressed fault can merge lanes from the old destination.
        form(
            name,
            [zd, pg, addr, End],
            if load { 6 | u8::from(first || nf) } else { 3 },
        )
        .writes(if load { 1 } else { 4 })
    };
    Some(if first || nf {
        f.ffr(true, true)
    } else {
        f.streaming(SME, 0)
    })
}

// Bits 31:29, 24, 23:21 and 15:13 of an SVE memory word.
const fn quad_key(w: u32) -> u32 {
    (w >> 22 & 0x380) | (w >> 18 & 0x78) | (w >> 13 & 7)
}

// The SVE2.1 quadword forms of [more] under 0xfff0_e000 and 0xffe0_e000,
// marked by [quad_key].
const QUADWORD: [u64; 16] = {
    const FORMS: [u32; 22] = [
        0xa510_2000,
        0xe500_e000,
        0xa590_2000,
        0xe5c0_e000,
        0xa490_e000,
        0xa510_e000,
        0xa590_e000,
        0xe440_0000,
        0xe480_0000,
        0xe4c0_0000,
        0xa500_8000,
        0xe500_4000,
        0xa580_8000,
        0xe5c0_4000,
        0xa4a0_8000,
        0xa520_8000,
        0xa5a0_8000,
        0xe460_0000,
        0xe4a0_0000,
        0xe4e0_0000,
        0xc400_a000,
        0xe420_2000,
    ];
    let mut table = [0; 16];
    let mut n = 0;
    while n < FORMS.len() {
        let k = quad_key(FORMS[n]);
        table[(k >> 6) as usize] |= 1 << (k & 63);
        n += 1;
    }
    table
};

/// A necessary condition for [more]: LD1R, LD1RQ and LD1RO, the
/// prefetches and the SVE2.1 quadword forms. The tests combine without
/// branches.
#[inline(always)]
fn more_candidate(w: u32) -> bool {
    let k = quad_key(w);
    let quadword = QUADWORD[(k >> 6) as usize] >> (k & 63) & 1 != 0;
    let prefetch = (w & 0xfe60_e000 == 0x8400_c000)
        | (w & 0xffc0_8000 == 0x85c0_0000)
        | (w & 0xbe60_e000 == 0x8400_e000)
        | (w & 0xbfa0_8000 == 0x8420_0000)
        | (w & 0xffe0_8000 == 0xc460_8000);
    (w & 0xfe40_8000 == 0x8440_8000)
        | (w & 0xfe40_e000 == 0xa400_0000)
        | (w & 0xfe50_e000 == 0xa400_2000)
        | (w & 16 == 0) & prefetch
        | quadword
}

#[inline(always)]
fn more(w: u32) -> Option<Form> {
    if !more_candidate(w) {
        return None;
    }
    more_forms(w)
}

fn more_forms(w: u32) -> Option<Form> {
    let high = (w >> 23 & 3) as u8;
    let low = (w >> 13 & 3) as u8;
    let xm = w >> 16 & 31;
    let mut access = Access {
        scalar: false,
        size: high,
        divisor: 0,
        count: 1,
        first_fault: false,
        signed_load: false,
        non_temporal: false,
        replicate_bytes: 0,
    };
    let zero = Pg(Policy::Zero, 10, 3);
    if w & 0xfe40_8000 == 0x8440_8000 {
        // The lower triangle selects sign extension with reversed size fields.
        let signed = high > low;
        let (size, elem) = if signed {
            (3 - high, 3 - low)
        } else {
            (high, low)
        };
        let name = (&[
            "ld1rb", "ld1rh", "ld1rw", "ld1rd", "ld1rsb", "ld1rsh", "ld1rsw",
        ])[usize::from(size) + if signed { 4 } else { 0 }];
        access.size = size;
        access.signed_load = signed;
        access.replicate_bytes = 1 << size;
        return Some(
            form(name, [VecReg(elem, 0), zero, Addressing(access), End], 6).streaming(SME, 0),
        );
    }
    let scalar = w & 0xfe40_e000 == 0xa400_0000;
    if scalar || w & 0xfe50_e000 == 0xa400_2000 {
        if scalar && xm == 31 {
            return None;
        }
        let octa = w & (1 << 21) != 0;
        let name = (&[
            ["ld1rqb", "ld1rqh", "ld1rqw", "ld1rqd"],
            ["ld1rob", "ld1roh", "ld1row", "ld1rod"],
        ])[usize::from(octa)][usize::from(high)];
        access.scalar = scalar;
        access.replicate_bytes = if octa { 32 } else { 16 };
        let f = form(name, [VecReg(high, 0), zero, Addressing(access), End], 6);
        return Some(if octa {
            f.requires(F64MM)
        } else {
            f.streaming(SME, 0)
        });
    }
    // Prefetch: no Zt field. Bit 4 is fixed zero. The low nibble always
    // remains editable, even when the architecture supplies no hint name.
    if w & 16 == 0 {
        let scalar = w & 0xfe60_e000 == 0x8400_c000;
        if scalar || w & 0xffc0_8000 == 0x85c0_0000 {
            if scalar && xm == 31 {
                return None;
            }
            access.size = if scalar { high } else { low };
            access.scalar = scalar;
            access.count = 0;
            access.divisor = 1; // MUL VL uses a full VL independent of size.
            return Some(prefetch(access.size, Addressing(access)).streaming(SME, 0));
        }
        let elem = if w & (1 << 30) != 0 { 3 } else { 2 };
        let vector = if w & 0xbe60_e000 == 0x8400_e000 {
            Some((high, VectorAddress::Immediate))
        } else if w & 0xbfa0_8000 == 0x8420_0000 || w & 0xffe0_8000 == 0xc460_8000 {
            let extend = if w & 0x8000 != 0 {
                Extend::None
            } else if w & (1 << 22) != 0 {
                Extend::Sxtw
            } else {
                Extend::Uxtw
            };
            Some((
                low,
                VectorAddress::Offset {
                    extend,
                    scaled: low != 0,
                },
            ))
        } else {
            None
        };
        if let Some((size, address)) = vector {
            return Some(prefetch(size, indirect(size, elem, address)));
        }
    }

    // SVE2.1 uses 128-bit vector elements with word or doubleword memory,
    // interleaved full quadwords, or quadwords with a vector of D bases.
    let key = w & 0xffe0_e000;
    let load = key == 0xc400_a000 || w >> 30 & 1 == 0;
    let pg = if load {
        zero
    } else {
        Pg(Policy::Filter, 10, 3)
    };
    let (name, addr, count) = if matches!(key, 0xc400_a000 | 0xe420_2000) {
        (
            if load { "ld1q" } else { "st1q" },
            indirect(QUAD, 3, VectorAddress::Scalar),
            1,
        )
    } else {
        let (scalar, size, count) = match w & 0xfff0_e000 {
            0xa510_2000 | 0xe500_e000 => (false, 2, 1),
            0xa590_2000 | 0xe5c0_e000 => (false, 3, 1),
            0xa490_e000 | 0xa510_e000 | 0xa590_e000 => (false, QUAD, high + 1),
            0xe440_0000 | 0xe480_0000 | 0xe4c0_0000 => (false, QUAD, ((w >> 22) as u8 & 3) + 1),
            _ => match key {
                0xa500_8000 | 0xe500_4000 => (true, 2, 1),
                0xa580_8000 | 0xe5c0_4000 => (true, 3, 1),
                0xa4a0_8000 | 0xa520_8000 | 0xa5a0_8000 => (true, QUAD, high + 1),
                0xe460_0000 | 0xe4a0_0000 | 0xe4e0_0000 => (true, QUAD, ((w >> 22) as u8 & 3) + 1),
                _ => return None,
            },
        };
        if scalar && xm == 31 {
            return None;
        }
        access.scalar = scalar;
        access.size = size;
        access.count = count;
        access.divisor = 1 << (QUAD - size);
        let names = &[
            ["ld1w", "ld1d", "ld2q", "ld3q", "ld4q"],
            ["st1w", "st1d", "st2q", "st3q", "st4q"],
        ];
        let id = if count > 1 { count } else { size - 2 };
        (
            names[usize::from(!load)][usize::from(id)],
            Addressing(access),
            count,
        )
    };
    let z = VecReg(QUAD, 0);
    let f = if count > 1 {
        form(name, [z, List(count), pg, addr], if load { 12 } else { 5 })
            .writes(if load { 1 } else { 8 })
            .streaming(SME2, ext::SME2P1)
    } else {
        form(name, [z, pg, addr, End], if load { 6 } else { 3 }).writes(if load { 1 } else { 4 })
    };
    Some(f.sve2().requires_ext(ext::SVE2P1))
}

fn indirect(size: u8, elem: u8, address: VectorAddress) -> Arg {
    Indirect(gather::Access {
        address,
        size,
        elem,
        first: false,
        signed: false,
    })
}

fn prefetch(size: u8, addr: Arg) -> Form {
    let name = (&["prfb", "prfh", "prfw", "prfd"])[usize::from(size)];
    // Read the predicate and address registers. No architecturally
    // guaranteed data access and no update to the base or index.
    form(name, [Prefetch, Pg(Policy::Filter, 10, 3), addr, End], 2).writes(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The selection reads only bits 31:13 and 4.
    #[test]
    fn more_candidate_is_necessary() {
        for x in 0..1u32 << 20 {
            let w = (x >> 1) << 13 | (x & 1) << 4;
            if more_forms(w).is_some() {
                assert!(more_candidate(w), "{w:08x}");
            }
        }
    }
}
