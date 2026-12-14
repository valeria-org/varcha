use super::*;

/// Enumerate the A-profile Advanced SIMD data processing forms, excluding
/// crypto and transfers. Each selector occurs once. Use [Op::code] for its
/// execution-state-specific key and [Op::example] for editable operands.
pub fn forms() -> impl Iterator<Item = Op> {
    // Primary operation, width selector and U. Only canonical keys pass
    // from_code, so the legality rules stay in the decoder.
    let primary = [0xf200_0000, 0xf300_0000]
        .into_iter()
        .flat_map(|u| (0..16).flat_map(move |op| [u | op << 8, u | op << 8 | 0x40]));
    let arithmetic = primary.clone().flat_map(|base| {
        let same = (0..4).flat_map(move |size| {
            let code = base | size << 20;
            [code, code | 0x10]
        });
        let mixed = (0..3).map(move |size| base | 0x0080_0000 | size << 20);
        same.chain(mixed)
    });
    // For widening shifts the low count bit distinguishes VSHLL from
    // VMOVL. The half-width fixed-point conversions use field 48.
    let shifts = primary.flat_map(|base| {
        [8, 9, 16, 17, 32, 33, 48, 64]
            .into_iter()
            .map(move |field| base | 0x0080_0010 | (field & 63) << 16 | (field & 64) << 1)
    });
    let constants =
        (0..16).flat_map(|cmode| (0..4).map(move |op| 0xf280_0010 | cmode << 8 | op << 5));
    let unary = (0..12).flat_map(|n| (0..32).map(move |sub| 0xf3b0_0000 | n << 16 | sub << 6));
    let rearrange = [0, 0x40].into_iter().flat_map(|q| {
        [
            0xf2b0_0000,
            0xf3b0_0800,
            0xf3b1_0c00,
            0xf3b2_0c00,
            0xf3b4_0c00,
        ]
        .into_iter()
        .map(move |base| base | q)
    });
    // Coprocessor-space forms keep their A32 bits in T32. FD encodes
    // a rotation operand and uses an FC form key.
    let extensions = [0xfc00_0000, 0xfe00_0000].into_iter().flat_map(|top| {
        [8, 12, 13].into_iter().flat_map(move |cp| {
            (0..8).flat_map(move |op| {
                let key = top | (op & 4) << 21 | (op & 3) << 20 | cp << 8;
                [key, key | 16, key | 64, key | 80]
            })
        })
    });
    arithmetic
        .chain(shifts)
        .chain(constants)
        .chain(unary)
        .chain(rearrange)
        .chain(extensions)
        .filter_map(Op::from_code)
}

impl Op {
    /// Editable example at address zero with no source bytes or incoming
    /// predicate. The selected profile determines availability as on decode.
    pub fn example(self, p: Profile) -> Result<Instruction<'static>> {
        validate(p, 0)?;
        if !matches!(p.mode, 16 | 32) || p.options & M_PROFILE != 0 {
            return Err(Error::Profile);
        }
        let f = describe(self.0).ok_or(Error::Operand)?;
        // Keep the destination and inputs separate, including D aliases of
        // Q registers. Leave lane, rotation, shift and table fields in place.
        let sources = match f.shape {
            Modified => 1,
            Two | Zero | Shift { .. } | Duplicate(_) | Maximum(_) => 4,
            _ => 0x0002_0004,
        };
        let mut i = Instruction::new(p, 0, &[], 0, "");
        unpack(&mut i, self.0 | sources, f)?;
        i.advance = 4;
        Ok(i)
    }
}
