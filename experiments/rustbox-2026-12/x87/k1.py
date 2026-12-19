EDITS = [
# capacity assertion
("""const _: () = assert!(PRIMARY + 21 * 8 < LEGACY_NOP);""",
"""const _: () = assert!(PRIMARY + 29 * 8 < LEGACY_NOP);"""),
# x87 members and register entries, before `packed`
("""/// Packed legacy SSE with equal register and memory widths. Other prefix""",
"""/// The size of an x87 escape's form for an operand size, in long mode as
/// in 32-bit mode: REX.W leaves it, 66 shortens the environment and state
/// records.
const fn x87_size(op: u16, g: u8, os: bool) -> u8 {
    x87::size(32, op, g, os)
}

/// The member of an x87 escape's group for ModRM.reg `g`: its memory form
/// as an `Rm` head of the memory size, marked `APART` and `X87` so that a
/// register form leaves for `X87_REGISTERS` behind the test of the 90 and
/// LEA entries, and `NO_MEMORY` where only the register forms exist. A
/// miss where neither does.
const fn x87_member(op: u16, g: u8) -> Entry {
    let memory = x87::form(op, g, x87_size(op, g, false), 0).is_ok();
    if !memory && X87_REGISTERS[(op as usize & 7) << 3 | g as usize].layout.is_none() {
        return MISS;
    }
    let width = |os| Width::new(x87_size(op, g, os), Layout::Rm);
    Entry {
        key: forms::form_key(op, g) as u16,
        widths: if memory {
            [width(false), width(false), width(true)]
        } else {
            [Width(0); 3]
        },
        flow: Flow::Next,
        layout: Some(Layout::Rm),
        prefixes: APART | X87 | if memory { 0 } else { NO_MEMORY },
    }
}

/// The register forms of the x87 escapes by the escape's low three bits
/// and ModRM.reg, where every ModRM.rm names one form with stack registers
/// alone, so that the form ID needs no ModRM.rm: an `Rm` head for one
/// ST(i), `RegRm` for ST0 and ST(i), `RmReg` for ST(i) and ST0, of the size
/// tag of ST(i), whose rows of `REG_FIELDS` and `LOW_FIELDS` give the
/// registers. Groups with reserved, historical or fixed-register members
/// (FLDZ, FCHS and the like) are misses, left to the x87 heads apart.
const X87_REGISTERS: &[Entry; 64] = &{
    use forms::Slot::{Empty, Fixed, Stack};
    let mut t = [MISS; 64];
    let mut n = 0;
    while n < 64 {
        let (op, g) = (0xd8 | (n >> 3) as u16, (n & 7) as u8 | 8);
        let size = x87_size(op, g, false);
        let mut layout = None;
        let mut rm = 0;
        let mut every = true;
        while rm < 8 {
            let here = match x87::form(op, g, size, rm) {
                Ok(f) if !x87::historical(op, g, rm) && f.subop == 0 => match f.slots {
                    [Stack, Empty, Empty] => Some(Layout::Rm),
                    [Fixed(r), Stack, Empty] if r.0 == Register::ST0.0 => Some(Layout::RegRm),
                    [Stack, Fixed(r), Empty] if r.0 == Register::ST0.0 => Some(Layout::RmReg),
                    _ => None,
                },
                _ => None,
            };
            every &= here.is_some()
                && (rm == 0 || matches!((here, layout), (Some(a), Some(b)) if a as u8 == b as u8));
            layout = here;
            rm += 1;
        }
        if every {
            let layout = layout.unwrap();
            assert!(matches!(forms::basic_flow(op, g, 0), Flow::Next));
            t[n] = Entry {
                key: forms::form_key(op, g) as u16,
                widths: [Width::new(size, layout); 3],
                flow: Flow::Next,
                layout: Some(layout),
                prefixes: 0,
            };
        }
        n += 1;
    }
    t
};

/// Packed legacy SSE with equal register and memory widths. Other prefix"""),
# CACHE construction
("""        } else if matches!(op, 0x110 | 0x111 | 0x114 | 0x115 | 0x128 | 0x129 | 0x151..=0x159 | 0x15b..=0x15f)
        {
            keys[raw] = packed(op);
        } else if forms::grouped(op) {""",
"""        } else if matches!(op, 0x110 | 0x111 | 0x114 | 0x115 | 0x128 | 0x129 | 0x151..=0x159 | 0x15b..=0x15f)
        {
            keys[raw] = packed(op);
        } else if matches!(op, 0xd8..=0xdf) {
            // The x87 escapes, as groups by ModRM.reg.
            let mut g = 0;
            while g < 8 {
                keys[base + g] = x87_member(op, g as u8);
                g += 1;
            }
            keys[raw] = group(&keys, base);
            base += 8;
        } else if forms::grouped(op) {"""),
("""/// Marks the entries of 90 and 8D in `prefixes`, apart from the legacy
/// prefix policy bits, so that `recognize` tests their operands behind one
/// test of the entry.
const APART: u8 = 0x80;""",
"""/// Marks the entries of 90 and 8D in `prefixes`, apart from the legacy
/// prefix policy bits, so that `recognize` tests their operands behind one
/// test of the entry, and the x87 members, whose register forms it reads
/// from `X87_REGISTERS` there.
const APART: u8 = 0x80;
/// Marks an x87 member, beside `APART`.
const X87: u8 = 0x10;
/// Marks an x87 member whose memory form is reserved.
const NO_MEMORY: u8 = 0x20;"""),
("""        assert!((e.prefixes & APART != 0) == (n == 0x90 || n == 0x8d));
        assert!(e.prefixes & APART == 0 || e.layout.is_some());""",
"""        assert!((e.prefixes & APART != 0) == (n == 0x90 || n == 0x8d || e.prefixes & X87 != 0));
        assert!(e.prefixes & APART == 0 || e.layout.is_some());
        assert!(e.prefixes & X87 == 0 || e.prefixes & APART != 0 && e.layout.is_some());"""),
# recognize_full: the APART block
("""    let Some(layout) = e.layout else {
        return Ok(None);
    };
    // The 90h alias with REX.B and LEA with a register operand, behind one
    // test of the entry.
    if e.prefixes & APART != 0 && (raw == 0x90 && rex & 1 != 0 || raw == 0x8d && mr >= 0xc0) {
        return Ok(None);
    }
    let width = e.widths[usize::from(wide)];
    let mut full = at + short;""",
"""    let Some(mut layout) = e.layout else {
        return Ok(None);
    };
    // The 90h alias with REX.B and LEA with a register operand, and the
    // x87 register forms, behind one test of the entry.
    if e.prefixes & APART != 0 {
        if e.prefixes & X87 == 0 {
            if raw == 0x90 && rex & 1 != 0 || raw == 0x8d && mr >= 0xc0 {
                return Ok(None);
            }
        } else if mr >= 0xc0 {
            e = &X87_REGISTERS[(raw & 7) << 3 | usize::from(mr >> 3 & 7)];
            let Some(register) = e.layout else {
                return Ok(None);
            };
            layout = register;
        } else if e.prefixes & NO_MEMORY != 0 {
            return Ok(None);
        }
    }
    let width = e.widths[usize::from(wide)];
    let mut full = at + short;"""),
# recognize: reject x87 register forms and reserved memory forms
("""    if os && e.flow != Flow::Next {
        return Ok(None);
    }
    // The 90h alias with REX.B and LEA with a register operand, behind one
    // test of the entry.
    if e.prefixes & APART != 0 && (raw == 0x90 && rex & 1 != 0 || raw == 0x8d && mr >= 0xc0) {
        return Ok(None);
    }""",
"""    if os && e.flow != Flow::Next {
        return Ok(None);
    }
    // The 90h alias with REX.B and LEA with a register operand, behind one
    // test of the entry. The x87 register forms and reserved memory forms
    // are left to the x87 heads apart and the general reader.
    if e.prefixes & APART != 0
        && (raw == 0x90 && rex & 1 != 0
            || raw == 0x8d && mr >= 0xc0
            || e.prefixes & X87 != 0 && (mr >= 0xc0 || e.prefixes & NO_MEMORY != 0))
    {
        return Ok(None);
    }"""),
]
