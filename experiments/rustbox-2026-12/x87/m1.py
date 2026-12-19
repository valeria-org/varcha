import sys
p = sys.argv[1]
d = open(p, 'rb').read().decode().replace('\r\n', '\n')
def rep(a, b, count=1):
    global d
    assert d.count(a) == count, (d.count(a), a[:70])
    d = d.replace(a, b)
# capacity and group size
rep("""// A power of two, so that a masked group index needs no bounds check.
const CAPACITY: usize = 1024;
const _: () = assert!(PRIMARY + 29 * 8 < LEGACY_NOP);""",
"""// A power of two, so that a masked group index needs no bounds check.
const CAPACITY: usize = 2048;
/// A group's members by ModRM.mod and ModRM.reg, the ModRM byte's top five
/// bits, so that the x87 escapes, whose register forms differ from their
/// memory forms, are groups as the others are: a member under the other
/// values of ModRM.mod repeats the member of its ModRM.reg.
const GROUP: usize = 32;
const _: () = assert!(PRIMARY + 29 * GROUP < LEGACY_NOP);""")
# x87_member: memory only, no APART; register entries as members
rep("""/// The member of an x87 escape's group for ModRM.reg `g`: its memory form
/// as an `Rm` head of the memory size, marked `APART` and `X87` so that a
/// register form leaves for `X87_REGISTERS` behind the test of the 90 and
/// LEA entries, and `NO_MEMORY` where only the register forms exist. A
/// miss where neither does.
const fn x87_member(op: u16, g: u8) -> Entry {
    let memory = x87::form(op, g, x87_size(op, g, false), 0).is_ok();
    if !memory && X87_REGISTERS[(op as usize & 7) << 3 | g as usize].layout.is_none() {
        return MISS;
    }
    let (long, short) = (
        Width::new(x87_size(op, g, false), Layout::Rm),
        Width::new(x87_size(op, g, true), Layout::Rm),
    );
    Entry {
        key: forms::form_key(op, g) as u16,
        widths: if memory {
            [long, long, short]
        } else {
            [Width(0); 3]
        },
        flow: Flow::Next,
        layout: Some(Layout::Rm),
        prefixes: APART | X87 | if memory { 0 } else { NO_MEMORY },
    }
}""",
"""/// The member of an x87 escape's group for ModRM.mod and ModRM.reg `top`:
/// a memory form as an `Rm` head of the memory size, a register form from
/// `X87_REGISTERS`, or a miss where the form is reserved.
const fn x87_member(op: u16, top: usize) -> Entry {
    let g = (top & 7) as u8;
    if top >= 24 {
        return X87_REGISTERS[(op as usize & 7) << 3 | g as usize];
    }
    if x87::form(op, g, x87_size(op, g, false), 0).is_err() {
        return MISS;
    }
    let (long, short) = (
        Width::new(x87_size(op, g, false), Layout::Rm),
        Width::new(x87_size(op, g, true), Layout::Rm),
    );
    Entry {
        key: forms::form_key(op, g) as u16,
        widths: [long, long, short],
        flow: Flow::Next,
        layout: Some(Layout::Rm),
        prefixes: 0,
    }
}""")
rep("""/// registers. Groups with reserved, historical or fixed-register members
/// (FLDZ, FCHS and the like) are misses, left to the x87 heads apart.""",
"""/// registers. Groups with reserved, historical or fixed-register members
/// (FLDZ, FCHS and the like), whose form ID needs ModRM.rm, are misses,
/// left to the x87 heads apart.""")
# group(): members over GROUP
rep("""    let mut g = 0;
    while g < 8 {
        let m = keys[base + g];
        if m.layout.is_some() {""",
"""    let mut g = 0;
    while g < GROUP {
        let m = keys[base + g];
        if m.layout.is_some() {""")
# CACHE construction
rep("""    keys[WIDE_NOP] = entry(0x11f, 0);
    let mut base = WIDE_NOP + 8;""",
"""    let mut g = 0;
    while g < GROUP {
        if g & 7 == 0 {
            keys[WIDE_NOP + g] = entry(0x11f, 0);
        }
        g += 1;
    }
    let mut base = WIDE_NOP + GROUP;""")
rep("""        } else if matches!(op, 0xd8..=0xdf) {
            // The x87 escapes, as groups by ModRM.reg.
            let mut g = 0;
            while g < 8 {
                keys[base + g] = x87_member(op, g as u8);
                g += 1;
            }
            keys[raw] = group(&keys, base);
            base += 8;
        } else if forms::grouped(op) {
            let mut g = 0;
            while g < 8 {
                keys[base + g] = entry(op, g as u8);
                g += 1;
            }
            keys[if raw == 0x82 { LEGACY_82 } else { raw }] = group(&keys, base);
            base += 8;""",
"""        } else if matches!(op, 0xd8..=0xdf) {
            // The x87 escapes, as groups by ModRM.mod and ModRM.reg.
            let mut g = 0;
            while g < GROUP {
                keys[base + g] = x87_member(op, g);
                g += 1;
            }
            keys[raw] = group(&keys, base);
            base += GROUP;
        } else if forms::grouped(op) {
            let mut g = 0;
            while g < GROUP {
                keys[base + g] = entry(op, (g & 7) as u8);
                g += 1;
            }
            keys[if raw == 0x82 { LEGACY_82 } else { raw }] = group(&keys, base);
            base += GROUP;""")
# APART docs and asserts back
rep("""/// Marks the entries of 90 and 8D in `prefixes`, apart from the legacy
/// prefix policy bits, so that `recognize` tests their operands behind one
/// test of the entry, and the x87 members, whose register forms it reads
/// from `X87_REGISTERS` there.
const APART: u8 = 0x80;
/// Marks an x87 member, beside `APART`.
const X87: u8 = 0x10;
/// Marks an x87 member whose memory form is reserved.
const NO_MEMORY: u8 = 0x20;""",
"""/// Marks the entries of 90 and 8D in `prefixes`, apart from the legacy
/// prefix policy bits, so that `recognize` tests their operands behind one
/// test of the entry.
const APART: u8 = 0x80;""")
rep("""        assert!((e.prefixes & APART != 0) == (n == 0x90 || n == 0x8d || e.prefixes & X87 != 0));
        assert!(e.prefixes & APART == 0 || e.layout.is_some());
        assert!(e.prefixes & X87 == 0 || e.prefixes & APART != 0 && e.layout.is_some());""",
"""        assert!((e.prefixes & APART != 0) == (n == 0x90 || n == 0x8d));
        assert!(e.prefixes & APART == 0 || e.layout.is_some());""")
# recognize_full back to the original APART test, group index by top five bits
rep("""    let Some(mut layout) = e.layout else {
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
    }""",
"""    let Some(layout) = e.layout else {
        return Ok(None);
    };
    // The 90h alias with REX.B and LEA with a register operand, behind one
    // test of the entry.
    if e.prefixes & APART != 0 && (raw == 0x90 && rex & 1 != 0 || raw == 0x8d && mr >= 0xc0) {
        return Ok(None);
    }""")
rep("""    // The 90h alias with REX.B and LEA with a register operand, behind one
    // test of the entry. The x87 register forms and reserved memory forms
    // are left to the x87 heads apart and the general reader.
    if e.prefixes & APART != 0
        && (raw == 0x90 && rex & 1 != 0
            || raw == 0x8d && mr >= 0xc0
            || e.prefixes & X87 != 0 && (mr >= 0xc0 || e.prefixes & NO_MEMORY != 0))
    {
        return Ok(None);
    }""",
"""    // The 90h alias with REX.B and LEA with a register operand, behind one
    // test of the entry.
    if e.prefixes & APART != 0 && (raw == 0x90 && rex & 1 != 0 || raw == 0x8d && mr >= 0xc0) {
        return Ok(None);
    }""")
# group index: recognize_full and recognize take the top five bits (the first and third occurrences)
lines = d.split('\n')
idx = [i for i, l in enumerate(lines) if l.strip() == 'let g = (mr >> 3) & 7;']
assert len(idx) == 3, idx
# escaped is the middle one (0F path); recognize_full first, recognize last
for i in (idx[0], idx[2]):
    lines[i] = lines[i].replace('let g = (mr >> 3) & 7;', 'let g = mr >> 3;')
d = '\n'.join(lines)
# SHORT_LENGTHS
rep("""                CACHE[(first.key as usize + (mr >> 3 & 7)) & (CAPACITY - 1)]""",
"""                CACHE[(first.key as usize + (mr >> 3)) & (CAPACITY - 1)]""")
# test adjustment back
s = d.index("                            let mut want =\n                                recognize::<_, true, false>(&p, Window::full(&w, true), key);\n                            // An x87 register form")
e = d.index("                            let got = recognize_full(&p, &w, |h, rex, mr, len| {")
d = d[:s] + "                            let want = recognize::<_, true, false>(&p, Window::full(&w, true), key);\n" + d[e:]
open(p, 'wb').write(d.replace('\n', '\r\n').encode())
print('ok')
