use super::*;

impl KncForm {
    /// The implicit writemask is also an output on restartable gathers,
    /// scatters and selected prefetch and arithmetic forms.
    pub fn writes_mask(self) -> bool {
        self.is_mvex()
            && self.opcode_map() == 2
            && (matches!(self.byte, 0x90 | 0x92 | 0xa0 | 0xa2 | 0xcc | 0xcd)
                || self.byte == 0xc6 && self.sub & 3 != 0)
    }
}

pub(crate) fn effects(i: &Instruction<'_>) -> Effects {
    let Some(k) = knc_form(i) else {
        return Effects::default();
    };
    if k.mnemonic() == "undoc" || k.ignores_mask() {
        return Effects::default();
    }
    let mut e = Effects {
        reads: ((1u8 << i.operands().len()) - 1) & !1,
        writes: 1,
        ..Effects::default()
    };
    if !k.is_mvex() {
        match k.byte {
            0x74 | 0x75 | 0x84 | 0x85 | 0xae => {
                e.reads = if k.byte == 0xae { 1 } else { 3 };
                e.writes = 0;
            }
            0x41..=0x43 | 0x45..=0x49 => e.reads |= 1,
            0x98 => {
                e.reads = 3;
                e.writes = 0;
                e.written = CF | ZF;
                e.cleared = STATUS & !e.written;
            }
            0xb8 => {
                e.written = ZF;
                e.cleared = STATUS & !ZF;
            }
            0xbc | 0xbd => {
                // Intel 327364-001, LZCNT/TZCNT/TZCNTI Flags Affected.
                // KNC defines the four other status bits as zero.
                e.written = CF | ZF;
                e.cleared = STATUS & !e.written;
                if k.pp() == 3 {
                    e.reads |= 1;
                }
            }
            _ => {}
        }
        return e;
    }
    let mask = i.modifiers & MASK != 0;
    let merge = mask
        && !(k.opcode_map() == 2 && matches!(k.byte, 0x64 | 0x65))
        && matches!(i.operands[0], Operand::Reg(_))
        && k.recipe().unwrap().slots[0] != Slot::Mask;
    if merge {
        e.reads |= 1;
    }
    if k.opcode_map() == 2 {
        match k.byte {
            0x55 | 0x98 | 0x9a | 0x9c | 0x9e | 0xa8 | 0xaa | 0xac | 0xae | 0xb5 | 0xb8 | 0xba
            | 0xbc | 0xbe => e.reads |= 1,
            0xd0 | 0xd1 | 0xd4 | 0xd5 if k.pp() == 0 => e.reads |= 1,
            0x5c..=0x5f | 0x6e | 0x6f => {
                e.reads |= 1;
                e.writes |= 2;
                // SET forms replace every carry/borrow bit when unmasked.
                // Other forms consume the preexisting bits as carry input.
                if !mask && k.byte & 1 != 0 {
                    e.reads &= !2;
                }
            }
            0xc6 => return Effects::default(),
            _ => {}
        }
    }
    if matches!((k.opcode_map(), k.byte), (1, 0xef | 0xfa) | (2, 0x6c))
        && i.operands[1] == i.operands[2]
        && matches!(
            mvex_options(i).map(|o| o.transform),
            Some(MvexTransform::Identity | MvexTransform::Control { .. })
        )
    {
        e.reads &= 1;
    }
    e
}
