//! Project the single-base extension catalogs onto the common load query.
//! Keep address availability separate from nominal effects. Use each
//! catalog's feature tests, masks and overlap rules, even for inactive forms.
use super::*;

pub(super) struct Access {
    pub effects: Effects,
    pub enabled: bool,
}

pub(super) fn query(i: &Instruction<'_>) -> Option<Access> {
    if i.profile.target != Target::Arm || i.profile.mode != 64 {
        return None;
    }
    let p = i.profile;
    if let Some(m) = lsui::info(i) {
        return Some(Access {
            enabled: m.form.enabled(p),
            effects: Effects {
                gpr_read: m.gpr_read,
                gpr_written: m.gpr_written,
                read_bytes: m.read_bytes,
                written_bytes: m.written_bytes,
                constrained: m.constrained,
                prefetch: false,
            },
        });
    }
    if let Some(m) = ordered::info(i) {
        let bytes = m.element_bits / 8 * m.elements;
        return Some(Access {
            enabled: m.form.enabled(p),
            effects: Effects {
                gpr_read: m.gpr_read,
                gpr_written: m.gpr_written,
                read_bytes: if m.form.load() { bytes } else { 0 },
                written_bytes: if m.form.load() { 0 } else { bytes },
                constrained: m.constrained,
                prefetch: false,
            },
        });
    }
    if let Some(m) = rcw::info(i) {
        let bytes = m.element_bits / 8 * m.elements;
        return Some(Access {
            enabled: m.form.enabled(p),
            effects: Effects {
                gpr_read: m.gpr_read,
                gpr_written: m.gpr_written,
                read_bytes: bytes,
                written_bytes: bytes,
                constrained: m.constrained,
                prefetch: false,
            },
        });
    }
    if let Some(m) = fpatomic::info(i) {
        // Even a non-returning STF operation performs a read-modify-write.
        let bytes = u8::try_from(m.element_bits / 8).ok()?;
        return Some(Access {
            enabled: p.extensions & m.extensions == m.extensions && p.options & NO_FP == 0,
            effects: Effects {
                gpr_read: m.gpr_read,
                read_bytes: bytes,
                written_bytes: bytes,
                ..Effects::default()
            },
        });
    }
    // Exclusive status and CASP register pairs move the memory operand
    // between slots. Derive the transfer size from the form, never the slot.
    let f = atomic::form(i)?;
    let m = atomic::properties(f, i);
    let bytes = m.element_bits / 8 * m.elements;
    Some(Access {
        enabled: f.enabled(p),
        effects: nominal(i, m.constrained, Some(bytes))?,
    })
}
