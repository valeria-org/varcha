EDITS = [
("""        plan: Plan::Replay {
            offset: at as u8,
            flow: f.flow(),
        },
        available: !x87::missing(*p, f),
    })
}
""",
"""        plan: Plan::Replay {
            offset: at as u8,
            flow: f.flow(),
        },
        available: !x87::missing(*p, f),
    })
}

// The x87 heads, by the low three bits of the escape and the ModRM byte:
// the form ID for a 32-bit operand size, the plain layout that the record
// fill reads its operands with in bits 18 and 19, and in bits 20 to 23
// the change of the form ID's size tag for a 16-bit operand size, which
// only the environment and state records have. A memory form is an `Rm`
// head of its memory size. A register form has the size tag of ST(i),
// whose rows of `REG_FIELDS` and `LOW_FIELDS` give ST0 for ModRM.reg and
// ST(i) for ModRM.rm: one stack register is an `Rm` head, ST0 and ST(i)
// a `RegRm` head and ST(i) and ST0 an `RmReg` head; FNSTSW AX is an `Rm`
// head of a word register. Zero for a reserved escape and for the
// historical ones, whose availability depends on the profile: the general
// reader decides those.
const X87_LAYOUT: u32 = 18;
const X87_SHORT: u32 = 20;
const X87_CODE: u32 = !(0x1ff << X87_LAYOUT);
const X87_LAYOUTS: [Layout; 4] = [Layout::Empty, Layout::Rm, Layout::RmReg, Layout::RegRm];
const X87_HEADS: &[u32; 2048] = &{
    use forms::Slot::{Empty, Fixed, Rm, Stack};
    let mut table = [0; 2048];
    let mut n = 0;
    while n < 2048 {
        let op = 0xd8 | (n >> 8) as u16;
        let mr = n as u8;
        let (g, rm) = ((mr >> 3) & 7 | ((mr >= 0xc0) as u8) << 3, mr & 7);
        let (long, short) = (x87::size(32, op, g, false), x87::size(16, op, g, false));
        if !x87::historical(op, g, rm)
            && let Ok(f) = x87::form(op, g, long, rm)
        {
            let layout = match f.slots {
                [Empty, Empty, Empty] => 0,
                [Rm(_) | Stack, Empty, Empty] => 1,
                [Fixed(r), Empty, Empty] if r.0 == Register::AX.0 && rm == 0 => 1,
                [Stack, Fixed(r), Empty] if r.0 == Register::ST0.0 => 2,
                [Fixed(r), Stack, Empty] if r.0 == Register::ST0.0 => 3,
                _ => panic!("an x87 form outside the plain layouts"),
            };
            assert!(matches!(X87_LAYOUTS[layout as usize], Layout::Rm) == (layout == 1));
            assert!(matches!(forms::basic_flow(op, g, f.subop), Flow::Next));
            // Only the environment and state records change size.
            let change = forms::size_tag(long) ^ forms::size_tag(short);
            assert!(change == 0 || g < 8 && matches!((op, g), (0xd9 | 0xdd, 4 | 6)));
            let code = forms::form_id(op, g, long, f.subop, 0);
            assert!(code != 0 && code & !X87_CODE == 0 && change < 16);
            table[n] = code | layout << X87_LAYOUT | (change as u32) << X87_SHORT;
        }
        n += 1;
    }
    table
};

/// An x87 escape `byte` at `at` in a complete window, from `X87_HEADS`,
/// for the default feature set. An escape with LOCK or a repeat prefix,
/// which the general reader rejects, a reserved escape and a historical
/// one miss.
#[inline(always)]
fn x87_head<const FULL: bool>(
    p: &Profile,
    w: Window<'_, FULL>,
    at: usize,
    byte: u8,
    os: bool,
    modifiers: u64,
) -> Result<Option<(Head, u8)>> {
    debug_assert!(FULL && (0xd8..=0xdf).contains(&byte));
    let mr = w.next(at + 1)?;
    let e = X87_HEADS[usize::from(byte & 7) << 8 | usize::from(mr)];
    if e == 0 || p.options != ALL_FEATURES || modifiers & (LOCK | HINT_F2 | HINT_F3) != 0 {
        return Ok(None);
    }
    let short = (p.mode == 16) ^ os;
    let change = if short { (e >> X87_SHORT) & 15 } else { 0 };
    let end = address_end(p, w, at + 1, mr, modifiers)?;
    debug_assert!(end <= 15);
    let head = Head {
        code: (e & X87_CODE) ^ change << 14,
        len: end as u8,
        offset: at as u8,
        flow: Flow::Next,
        layout: X87_LAYOUTS[(e >> X87_LAYOUT) as usize & 3],
        modifiers,
        _abi: 0,
    };
    Ok(Some((head, mr)))
}
"""),
]
