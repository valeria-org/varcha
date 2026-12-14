//! Independent scalar integer selectors. The assignments and architectural
//! operand order come from the encoding diagrams listed in INTEGER.md.
//! No product tables or disassembled output supply the expected fields.
#![cfg(all(feature = "asm", feature = "info", feature = "format"))]
mod support;

use Operand::{Imm, Mem, Reg, Signed, Target};
use std::collections::BTreeSet;
use varcha_core::{Error, Flow, Memory, Operand, Profile, State, Syntax};
use varcha_mips::*;

type O = Operand<'static>;
const D: O = Reg(3);
const S: O = Reg(4);
const T: O = Reg(6);
const IP: u64 = 0x1004;

struct Case {
    code: u32,
    word: u32,
    name: &'static str,
    operands: Vec<O>,
    reads: u8,
    writes: u8,
    flags: u64,
    /// Implicit data registers of lists and pairs, including the first.
    data: u32,
}

fn case(code: u32, bits: u32, name: &'static str, operands: &[O], reads: u8, writes: u8) -> Case {
    assert_eq!(code & bits, 0, "{name}");
    Case {
        code,
        word: code | bits,
        name,
        operands: operands.into(),
        reads,
        writes,
        flags: 0,
        data: 0,
    }
}

fn bytes(p: Profile, w: u32) -> [u8; 4] {
    if p.options & BIG_ENDIAN != 0 {
        w.to_be_bytes()
    } else if p.options & MICROMIPS != 0 {
        w.rotate_left(16).to_le_bytes()
    } else {
        w.to_le_bytes()
    }
}

impl Case {
    fn flags(mut self, flags: u64) -> Self {
        self.flags = flags;
        self
    }

    fn multi(mut self, data: u32) -> Self {
        self.data = data;
        self
    }

    fn expected(&self) -> standard::Access {
        let mut a = standard::Access {
            register_mask: self.data,
            partial: self.flags & PARTIAL != 0,
            ..Default::default()
        };
        for (k, op) in self.operands.iter().enumerate() {
            let r = self.reads & (1 << k) != 0;
            let w = self.writes & (1 << k) != 0;
            match op {
                Reg(n) => {
                    if r {
                        a.gpr_read |= 1 << n;
                    }
                    if w {
                        a.gpr_written |= 1 << n;
                    }
                }
                Mem(m) => {
                    if m.target.is_none() {
                        a.gpr_read |= 1 << m.base;
                    }
                    if r {
                        a.gpr_written |= self.data;
                    }
                    if w {
                        a.gpr_read |= self.data;
                    }
                    a.memory_read = r;
                    a.memory_written = w;
                    a.memory_bits = m.width;
                    a.count = self.data.count_ones().max(1) as u8;
                    a.element_bits = m.width / a.count as u16;
                }
                _ => {}
            }
        }
        if self.flags & LINK != 0 && !self.name.starts_with("jalr") {
            a.gpr_written |= 1 << 31;
        }
        a
    }

    fn text(&self, mc: bool) -> String {
        let mut operands = Vec::new();
        if mc && matches!(self.name, "div" | "divu" | "ddiv" | "ddivu") {
            // Suppress the assembler's software division macro.
            operands.push("$0".to_owned());
        }
        for o in &self.operands {
            operands.push(match *o {
                Reg(n) => format!("${n}"),
                Signed(n) => n.to_string(),
                Imm(_) if matches!(self.name, "ldm" | "sdm") => "$16, $17, $18".to_owned(),
                Imm(n) => n.to_string(),
                Mem(Memory {
                    target: Some(t), ..
                }) => format!("{t:#x}"),
                Mem(_) if matches!(self.name, "lldp" | "scdp") => "($4)".to_owned(),
                Mem(m) => format!("{}(${})", m.displacement, m.base),
                Target(t) if mc && self.name.starts_with('b') => (t - IP - 4).to_string(),
                Target(t) => format!("{t:#x}"),
                _ => unreachable!(),
            });
        }
        format!("{} {}", self.name, operands.join(", "))
    }

    fn check(&self, p: Profile) {
        let raw = bytes(p, self.word);
        let (i, state) = decode(p, &raw, IP, State::default(), true)
            .unwrap_or_else(|e| panic!("{} {:#010x} {e:?}", self.name, self.word));
        assert_eq!((i.mnemonic, i.code), (self.name, self.code));
        assert_eq!(i.operands(), self.operands, "{}", self.name);
        assert!(i.available);
        assert_eq!(
            (i.effects.reads, i.effects.writes),
            (self.reads, self.writes),
            "{}",
            self.name
        );
        assert_eq!(i.modifiers, self.flags, "{}", self.name);
        let micro = p.options & MICROMIPS != 0;
        let build = if micro {
            micro::from_code
        } else {
            standard_from_code
        };
        let effects = if micro {
            micro::effects
        } else {
            standard::effects
        };
        let wrong = if micro {
            standard::effects
        } else {
            micro::effects
        };
        assert_eq!(effects(&i), Some(self.expected()), "{}", self.name);
        assert_eq!(wrong(&i), None);
        let made = build(p, IP, self.code, &self.operands).unwrap();
        assert_eq!(made.effects, i.effects);
        assert_eq!(made.flow, i.flow);
        assert_eq!(effects(&made), Some(self.expected()));
        let mut out = [0; 4];
        for v in [i, made] {
            let mut s = String::new();
            format(&v, Syntax::Default, &mut s).unwrap();
            assert_eq!(s, self.text(false));
            assert_eq!(encode(&v, IP, &mut out), Ok(4));
            assert_eq!(out, raw);
        }
        assert_eq!(i.bytes, raw);
        assert_eq!(
            decode(p, &raw[..3], IP, State::default(), true).unwrap_err(),
            Error::Truncated
        );
        if self.flags & DELAYED == 0 {
            assert_eq!(state, State::default());
            assert_eq!(i.flow, Flow::Next);
            assert_eq!(check_move(&i), Ok(()));
            if !matches!(self.name, "ldpc" | "lwupc") {
                assert_eq!(encode(&i, IP + 16, &mut out), Ok(4));
                assert_eq!(out, raw);
            }
            return;
        }
        assert_eq!(
            i.flow,
            match self.name {
                "j" => Flow::Branch,
                "jr" | "jr.hb" => Flow::Indirect,
                _ if self.flags & LINK != 0 => Flow::Call,
                _ => Flow::Conditional,
            }
        );
        let (slot, end) = decode(p, &[0; 4], IP + 4, state, true).unwrap();
        assert_eq!(end, State::default());
        assert_eq!(
            delay_slot(&slot),
            Some(DelaySlot {
                origin: IP,
                annul_on_false: self.flags & LIKELY != 0
            })
        );
        assert_eq!(check_move(&i), Err(Error::Context));
        assert_eq!(
            decode(p, &raw, IP + 4, state, true).unwrap_err(),
            Error::Context
        );
        let mut pair = [0xff; 8];
        assert_eq!(
            encode_pair(&i, &slot, IP + 4, &mut pair[..7]),
            Err(Error::Capacity(8))
        );
        assert_eq!(pair, [0xff; 8]);
        assert_eq!(encode_pair(&i, &slot, IP + 4, &mut pair), Ok(8));
        let word = if self.name.starts_with('b') {
            self.word - 1
        } else {
            self.word
        };
        assert_eq!(pair[..4], bytes(p, word));
        assert_eq!(pair[4..], [0; 4]);
    }
}

fn delayed() -> Vec<Case> {
    let mut cases = vec![];
    // Displacement +20 words relative to the delay instruction.
    for (major, name) in [
        (4, "beq"),
        (5, "bne"),
        (6, "blez"),
        (7, "bgtz"),
        (20, "beql"),
        (21, "bnel"),
        (22, "blezl"),
        (23, "bgtzl"),
    ] {
        let target = Target(IP + 84);
        let c = if major & 2 == 0 {
            case(major << 26, 0x0086_0014, name, &[S, T, target], 3, 0)
        } else {
            case(major << 26, 0x0080_0014, name, &[S, target], 1, 0)
        };
        cases.push(c.flags(DELAYED | if major >= 20 { LIKELY } else { 0 }));
    }
    for (minor, name) in [
        (0, "bltz"),
        (1, "bgez"),
        (2, "bltzl"),
        (3, "bgezl"),
        (16, "bltzal"),
        (17, "bgezal"),
        (18, "bltzall"),
        (19, "bgezall"),
    ] {
        let flags =
            DELAYED | if minor >= 16 { LINK } else { 0 } | if minor & 2 != 0 { LIKELY } else { 0 };
        cases.push(
            case(
                0x04000000 | minor << 16,
                0x0080_0014,
                name,
                &[S, Target(IP + 84)],
                1,
                0,
            )
            .flags(flags),
        );
    }
    for (major, name, flags) in [(2, "j", 0), (3, "jal", LINK), (29, "jalx", LINK | EXCHANGE)] {
        cases.push(case(major << 26, 128, name, &[Target(512)], 0, 0).flags(DELAYED | flags));
    }
    for (fun, name, hazard) in [
        (8, "jr", 0),
        (9, "jalr", 0),
        (0x408, "jr.hb", HAZARD_BARRIER),
        (0x409, "jalr.hb", HAZARD_BARRIER),
    ] {
        cases.push(if fun & 1 == 0 {
            case(fun, 0x0080_0000, name, &[S], 1, 0).flags(DELAYED | hazard)
        } else {
            case(fun, 0x0080_1800, name, &[D, S], 2, 1).flags(DELAYED | hazard | LINK)
        });
    }
    cases
}

// Modes shared with microMIPS64. Use the same destination ($3), source
// register ($4), bit position and size in both encodings.
fn fields(cases: &mut Vec<Case>, micro: bool) {
    for (name, fun, minor, low, high, pos, len) in [
        ("dext", 3, 0x2c, 5, 8, 5, 9),
        ("dextm", 1, 0x24, 5, 8, 5, 41),
        ("dextu", 2, 0x14, 5, 8, 37, 9),
        ("dins", 7, 0x0c, 5, 8, 5, 4),
        ("dinsm", 5, 0x04, 5, 8, 5, 36),
        ("dinsu", 6, 0x34, 5, 8, 37, 4),
        ("ext", 0, 0, 5, 8, 5, 9),
        ("ins", 4, 0, 5, 8, 5, 4),
    ] {
        if micro && minor == 0 {
            continue;
        }
        let (code, bits) = if micro {
            (0x58000000 | minor, 0x00640000)
        } else {
            (0x7c000000 | fun, 0x00830000)
        };
        cases.push(case(
            code,
            bits | low << 6 | high << 11,
            name,
            &[D, S, Imm(pos), Imm(len)],
            if fun >= 4 { 3 } else { 2 },
            1,
        ));
    }
}

fn memory(code: u32, base_and_rt: u32, name: &'static str, width: u16, offset_bits: u32) -> Case {
    let store = name.starts_with('s');
    let partial = matches!(
        name,
        "ldl" | "ldr" | "sdl" | "sdr" | "lwl" | "lwr" | "swl" | "swr"
    );
    let reservation = matches!(name, "ll" | "lld" | "sc" | "scd");
    let pair = matches!(name, "ldp" | "sdp");
    let list = matches!(name, "ldm" | "sdm");
    let mask = if pair {
        0x18
    } else if list {
        0x70000
    } else {
        0
    };
    let operand = if list { Imm(mask.into()) } else { D };
    let displacement = -120;
    let mem = Mem(Memory {
        base: 4,
        width,
        displacement,
        ..Default::default()
    });
    let bits = base_and_rt | ((1 << offset_bits) - 120);
    let read = if store {
        1
    } else if partial {
        3
    } else {
        2
    };
    let write = if !store {
        1
    } else if reservation {
        3
    } else {
        2
    };
    let flags = match (partial, reservation, store) {
        (true, ..) => PARTIAL,
        (_, true, true) => RESERVATION | CONDITIONAL_WRITE,
        (_, true, false) => RESERVATION,
        _ => 0,
    };
    case(code, bits, name, &[operand, mem], read, write)
        .flags(flags)
        .multi(mask)
}

fn classic() -> Vec<Case> {
    let mut cases = Vec::new();
    for (fun, name) in [
        (32, "add"),
        (33, "addu"),
        (34, "sub"),
        (35, "subu"),
        (36, "and"),
        (37, "or"),
        (38, "xor"),
        (39, "nor"),
        (42, "slt"),
        (43, "sltu"),
        (44, "dadd"),
        (45, "daddu"),
        (46, "dsub"),
        (47, "dsubu"),
        (10, "movz"),
        (11, "movn"),
        (0x70000002, "mul"),
    ] {
        let flags = match fun {
            10 | 11 => CONDITIONAL_WRITE,
            0x70000002 => WRITE_HI | WRITE_LO,
            _ => 0,
        };
        cases.push(case(fun, 0x00861800, name, &[D, S, T], 6, 1).flags(flags));
    }
    for (op, name) in [
        (8, "addi"),
        (9, "addiu"),
        (10, "slti"),
        (11, "sltiu"),
        (24, "daddi"),
        (25, "daddiu"),
        (12, "andi"),
        (13, "ori"),
        (14, "xori"),
    ] {
        let immediate = if (12..=14).contains(&op) {
            Imm(65528)
        } else {
            Signed(-8)
        };
        cases.push(case(op << 26, 0x0083fff8, name, &[D, S, immediate], 2, 1));
    }
    cases.push(case(0x3c000000, 0x0003fff8, "lui", &[D, Imm(65528)], 0, 1));
    for (code, name) in [
        (0, "sll"),
        (2, "srl"),
        (3, "sra"),
        (0x200002, "rotr"),
        (56, "dsll"),
        (58, "dsrl"),
        (59, "dsra"),
        (0x20003a, "drotr"),
        (60, "dsll32"),
        (62, "dsrl32"),
        (63, "dsra32"),
        (0x20003e, "drotr32"),
    ] {
        cases.push(case(code, 0x00041fc0, name, &[D, S, Imm(31)], 2, 1));
    }
    for (code, name) in [
        (4, "sllv"),
        (6, "srlv"),
        (7, "srav"),
        (70, "rotrv"),
        (20, "dsllv"),
        (22, "dsrlv"),
        (23, "dsrav"),
        (86, "drotrv"),
    ] {
        cases.push(case(code, 0x00c41800, name, &[D, S, T], 6, 1));
    }
    for (code, name) in [
        (0x7c000420, "seb"),
        (0x7c000620, "seh"),
        (0x7c0000a0, "wsbh"),
        (0x7c0000a4, "dsbh"),
        (0x7c000164, "dshd"),
    ] {
        cases.push(case(code, 0x00041800, name, &[D, S], 2, 1));
    }
    for (minor, name) in [(32, "clz"), (33, "clo"), (36, "dclz"), (37, "dclo")] {
        cases.push(case(0x70000000 | minor, 0x00831800, name, &[D, S], 2, 1));
    }
    fields(&mut cases, false);
    for (code, name) in [
        (24, "mult"),
        (25, "multu"),
        (26, "div"),
        (27, "divu"),
        (28, "dmult"),
        (29, "dmultu"),
        (30, "ddiv"),
        (31, "ddivu"),
        (0x70000000, "madd"),
        (0x70000001, "maddu"),
        (0x70000004, "msub"),
        (0x70000005, "msubu"),
    ] {
        let extra = if code > 31 { READ_HI | READ_LO } else { 0 };
        cases.push(case(code, 0x00860000, name, &[S, T], 3, 0).flags(WRITE_HI | WRITE_LO | extra));
    }
    for (code, name, flags) in [(16, "mfhi", READ_HI), (18, "mflo", READ_LO)] {
        cases.push(case(code, 0x1800, name, &[D], 0, 1).flags(flags));
    }
    for (code, name, flags) in [(17, "mthi", WRITE_HI), (19, "mtlo", WRITE_LO)] {
        cases.push(case(code, 0x800000, name, &[S], 1, 0).flags(flags));
    }
    for (op, name, width) in [
        (32, "lb", 8),
        (33, "lh", 16),
        (35, "lw", 32),
        (36, "lbu", 8),
        (37, "lhu", 16),
        (39, "lwu", 32),
        (55, "ld", 64),
        (40, "sb", 8),
        (41, "sh", 16),
        (43, "sw", 32),
        (63, "sd", 64),
        (34, "lwl", 32),
        (38, "lwr", 32),
        (42, "swl", 32),
        (46, "swr", 32),
        (26, "ldl", 64),
        (27, "ldr", 64),
        (44, "sdl", 64),
        (45, "sdr", 64),
        (48, "ll", 32),
        (52, "lld", 64),
        (56, "sc", 32),
        (60, "scd", 64),
    ] {
        cases.push(memory(op << 26, 0x00830000, name, width, 16));
    }
    cases
}

fn extension(r6: bool) -> Vec<Case> {
    let mut cases = Vec::new();
    for (minor, name) in [
        (0x110, "dadd"),
        (0x150, "daddu"),
        (0x190, "dsub"),
        (0x1d0, "dsubu"),
    ] {
        cases.push(case(0x58000000 | minor, 0x00c41800, name, &[D, S, T], 6, 1));
    }
    for (minor, name) in [
        (0x00, "dsll"),
        (0x40, "dsrl"),
        (0x80, "dsra"),
        (0xc0, "drotr"),
        (0x08, "dsll32"),
        (0x48, "dsrl32"),
        (0x88, "dsra32"),
        (0xc8, "drotr32"),
    ] {
        cases.push(case(
            0x58000000 | minor,
            0x0064f800,
            name,
            &[D, S, Imm(31)],
            2,
            1,
        ));
    }
    for (minor, name) in [
        (0x10, "dsllv"),
        (0x50, "dsrlv"),
        (0x90, "dsrav"),
        (0xd0, "drotrv"),
    ] {
        cases.push(case(0x58000000 | minor, 0x00861800, name, &[D, S, T], 6, 1));
    }
    for (minor, name) in [
        (0x4b3c, "dclo"),
        (0x5b3c, "dclz"),
        (0x7b3c, "dsbh"),
        (0xfb3c, "dshd"),
    ] {
        cases.push(case(0x58000000 | minor, 0x00640000, name, &[D, S], 2, 1));
    }
    cases.push(case(
        0x5c000000,
        0x0064fff8,
        "daddiu",
        &[D, S, Signed(-8)],
        2,
        1,
    ));
    fields(&mut cases, true);
    for (code, name, width, bits) in [
        (0xdc000000, "ld", 64, 16),
        (0xd8000000, "sd", 64, 16),
        (0x6000e000, "lwu", 32, 12),
        (0x20004000, "ldp", 128, 12),
        (0x2000c000, "sdp", 128, 12),
        (0x20007000, "ldm", 192, 12),
        (0x2000f000, "sdm", 192, 12),
        (0x60007000, "lld", 64, if r6 { 9 } else { 12 }),
        (0x6000f000, "scd", 64, if r6 { 9 } else { 12 }),
    ] {
        cases.push(memory(code, 0x00640000, name, width, bits));
    }
    if !r6 {
        cases.push(case(
            0x5800001c,
            0x0064fe00,
            "daddi",
            &[D, S, Signed(-8)],
            2,
            1,
        ));
        for (minor, name) in [
            (0x8b3c, "dmult"),
            (0x9b3c, "dmultu"),
            (0xab3c, "ddiv"),
            (0xbb3c, "ddivu"),
        ] {
            cases.push(
                case(0x58000000 | minor, 0x00c40000, name, &[S, T], 3, 0)
                    .flags(WRITE_HI | WRITE_LO),
            );
        }
        for (minor, name) in [
            (0x4000, "ldl"),
            (0x5000, "ldr"),
            (0xc000, "sdl"),
            (0xd000, "sdr"),
        ] {
            cases.push(memory(0x60000000 | minor, 0x00640000, name, 64, 12));
        }
        return cases;
    }
    for (minor, name) in [
        (0x18, "dmul"),
        (0x58, "dmuh"),
        (0x98, "dmulu"),
        (0xd8, "dmuhu"),
        (0x118, "ddiv"),
        (0x158, "dmod"),
        (0x198, "ddivu"),
        (0x1d8, "dmodu"),
    ] {
        cases.push(case(0x58000000 | minor, 0x00c41800, name, &[D, S, T], 6, 1));
    }
    cases.push(case(
        0x42000000,
        0x0004fff8,
        "dati",
        &[S, S, Imm(65528)],
        2,
        1,
    ));
    cases.push(case(
        0x42200000,
        0x0004fff8,
        "dahi",
        &[S, S, Imm(65528)],
        2,
        1,
    ));
    cases.push(case(
        0xf0000000,
        0x0064fff8,
        "daui",
        &[D, S, Imm(65528)],
        2,
        1,
    ));
    cases.push(case(0x58000b3c, 0x00830000, "dbitswap", &[D, S], 2, 1));
    cases.push(case(
        0x58000100,
        0x00c41e00,
        "dlsa",
        &[D, S, T, Imm(4)],
        6,
        1,
    ));
    cases.push(case(
        0x5800001c,
        0x00c41f00,
        "dalign",
        &[D, S, T, Imm(7)],
        6,
        1,
    ));
    for (code, name, width, target) in [
        (0x78180000, "ldpc", 64, 0x1018),
        (0x78100000, "lwupc", 32, 0x1010),
    ] {
        let mem = Mem(Memory {
            target: Some(target),
            width,
            ..Default::default()
        });
        cases.push(case(code, 0x00600003, name, &[D, mem], 2, 1));
    }
    let mem = Mem(Memory {
        base: 4,
        width: 128,
        ..Default::default()
    });
    cases.push(
        case(0x60005000, 0x00640060, "lldp", &[D, T, mem], 4, 3)
            .flags(RESERVATION)
            .multi(0x48),
    );
    cases.push(
        case(0x6000d000, 0x00640060, "scdp", &[D, T, mem], 3, 5)
            .flags(RESERVATION | CONDITIONAL_WRITE)
            .multi(0x48),
    );
    cases
}

#[test]
fn integer_profiles() {
    for (p, cases, n) in [
        (MIPS32, delayed(), 23),
        (MIPS64, classic(), 103),
        (MIPS64.with_options(MICROMIPS), extension(false), 45),
        (MIPS64.with_options(MICROMIPS | R6), extension(true), 54),
    ] {
        assert_eq!(cases.len(), n);
        let mut names = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for c in cases {
            assert!(names.insert(c.name));
            assert!(ids.insert(c.code));
            for order in [0, BIG_ENDIAN] {
                c.check(p.with_options(p.options | order));
                if p.options & MICROMIPS != 0 {
                    let narrow = MIPS32.with_options(p.options | order);
                    assert!(
                        decode(narrow, &bytes(narrow, c.word), IP, State::default(), true).is_err(),
                        "{} on 32",
                        c.name
                    );
                    assert!(
                        micro::from_code(narrow, IP, c.code, &c.operands).is_err(),
                        "{} on 32",
                        c.name
                    );
                }
            }
        }
    }
}

/// The assembler lacks microMIPS64. Restrict its independent comparison
/// to the two standard modes. No disassembly output is used as input.
#[test]
#[ignore = "requires MIPS-enabled llc and llvm-objcopy in LLVM_BIN"]
fn llvm_integer_profiles() {
    for (p, cases, cpu, arch) in [
        (MIPS32, delayed(), "mips32r2", "mips"),
        (MIPS64, classic(), "mips64r2", "mips64"),
    ] {
        let mut source = String::from(r#"module asm ".set noat\0A.set noreorder\0A"#);
        for c in &cases {
            source.push_str(&c.text(true));
            source.push_str("\\0A");
        }
        source.push_str("\"\n");
        for (suffix, order) in [("", BIG_ENDIAN), ("el", 0)] {
            let triple = format!("-mtriple={arch}{suffix}");
            let obj = support::llvm(
                "llc",
                &[&triple, &format!("-mcpu={cpu}"), "-filetype=obj", "-o", "-"],
                source.as_bytes().into(),
            );
            let actual = support::llvm(
                "llvm-objcopy",
                &["-O", "binary", "--only-section=.text", "-", "-"],
                obj,
            );
            for (c, w) in cases.iter().zip(actual.as_chunks::<4>().0) {
                assert_eq!(*w, bytes(p.with_options(order), c.word), "{}", c.text(true));
            }
            assert_eq!(actual.len(), cases.len() * 4);
        }
    }
}

#[test]
fn link_registers_and_wrap() {
    for flags in [0, BIG_ENDIAN] {
        let p = MIPS32.with_options(flags);
        // All rs/rd combinations including $0, the ABI return and
        // equal-register restarts. Hazard-barrier forms have the same masks.
        for code in [9, 0x409] {
            for rs in 0..32 {
                for rd in 0..32 {
                    let wire = bytes(p, code | rs << 21 | rd << 11);
                    let (i, state) = decode(p, &wire, 0xffff_fffc, State::default(), true).unwrap();
                    let a = standard::effects(&i).unwrap();
                    assert_eq!(
                        (a.gpr_read, a.gpr_written),
                        ((1 << rs) & !1, (1 << rd) & !1)
                    );
                    assert_eq!(a.unpredictable, rs == rd);
                    assert_eq!(i.modifiers & LINK != 0, rd != 0);
                    let (slot, _) = decode(p, &[0; 4], 0, state, true).unwrap();
                    let made = standard_from_code(p, i.ip, i.code, i.operands());
                    let moved = encode_pair(&i, &slot, 0x1000, &mut [0; 8]);
                    if rs == rd {
                        assert_eq!(made.unwrap_err(), Error::Operand);
                        assert_eq!(moved, Err(Error::Operand));
                    } else {
                        assert_eq!(standard::effects(&made.unwrap()), Some(a));
                        assert_eq!(moved, Ok(8));
                    }
                }
            }
        }
        for c in delayed() {
            if c.name.starts_with('b') {
                let wire = bytes(p, c.word);
                let (i, _) = decode(p, &wire, 0xffff_fffc, State::default(), true).unwrap();
                assert_eq!(i.operands().last(), Some(&Target(80)));
                let mut out = [0xaa; 4];
                assert_eq!(encode(&i, 0x2_0100, &mut out), Err(Error::Range));
                assert_eq!(out, [0xaa; 4]);
                if c.flags & LINK != 0 {
                    let reserved = bytes(p, c.word | 31 << 21);
                    let (bad, _) = decode(p, &reserved, IP, State::default(), true).unwrap();
                    assert!(standard::effects(&bad).unwrap().unpredictable);
                    assert_eq!(encode(&bad, IP, &mut out), Err(Error::Operand));
                }
            } else if c.operands == [Target(512)] {
                let wire = bytes(p, c.word);
                let (j, _) = decode(p, &wire, 0x0fff_fffc, State::default(), true).unwrap();
                assert_eq!(j.operands(), [Target(0x1000_0200)]);
                assert_eq!(encode(&j, 0x0fff_fff8, &mut []), Err(Error::Range));
            }
        }
    }
}

#[test]
fn micro_bitfield_legality() {
    // All two-field assignments for each distinct 64-bit insert / extract.
    // Upper insert and lower insert require msb >= lsb. Middle insert
    // always crosses 32, while upper and middle extracts can overrun 64.
    for flags in [0, R6, BIG_ENDIAN, R6 | BIG_ENDIAN] {
        let p = MIPS64.with_options(MICROMIPS | flags);
        let mut valid = 0;
        for minor in [0x04, 0x0c, 0x34, 0x14, 0x24, 0x2c] {
            for low in 0..32 {
                for high in 0..32 {
                    let word = 0x58640000 | high << 11 | low << 6 | minor;
                    let wire = bytes(p, word);
                    let result = decode(p, &wire, IP, State::default(), true);
                    let legal = match minor {
                        0x0c | 0x34 => high >= low,
                        0x14 | 0x24 => high + low < 32,
                        _ => true,
                    };
                    if !legal {
                        assert_eq!(result.unwrap_err(), Error::Invalid);
                        continue;
                    }
                    valid += 1;
                    let (i, _) = result.unwrap();
                    assert_eq!(i.code, 0x58000000 | minor);
                    let mut v = micro::from_code(p, IP, i.code, i.operands()).unwrap();
                    let mut out = [0; 4];
                    assert_eq!(encode(&v, IP, &mut out), Ok(4));
                    assert_eq!(out, wire);
                    v.operands[3] = Imm(0);
                    assert_eq!(encode(&v, IP, &mut out), Err(Error::Range));
                    assert_eq!(out, wire);
                }
            }
        }
        assert_eq!(valid, 4160);
    }
}

#[test]
fn micro_r6_reassigned_and_reserved_fields() {
    for order in [0, BIG_ENDIAN] {
        let old = MIPS64.with_options(MICROMIPS | order);
        let new = MIPS64.with_options(MICROMIPS | order | R6);
        for (word, first, second) in [
            (0x58c41f1c, "daddi", "dalign"),
            (0x60645060, "ldr", "lldp"),
            (0x6064d060, "sdr", "scdp"),
            (0x5864f888, "dsra32", "dsra32"),
            (0x5864f884, "dinsm", "dinsm"),
        ] {
            let wire = bytes(old, word);
            let (a, _) = decode(old, &wire, IP, State::default(), true).unwrap();
            let (b, _) = decode(new, &wire, IP, State::default(), true).unwrap();
            assert_eq!((a.mnemonic, b.mnemonic), (first, second));
            if first != second {
                assert!(micro::from_code(new, IP, a.code, a.operands()).is_err());
                assert!(micro::from_code(old, IP, b.code, b.operands()).is_err());
            }
        }
        for word in [0x60647200, 0x6064f200, 0x60645001, 0x6064d001] {
            let wire = bytes(old, word);
            assert!(decode(old, &wire, IP, State::default(), true).is_ok());
            assert!(decode(new, &wire, IP, State::default(), true).is_err());
        }
        assert_eq!(
            decode(new, &bytes(new, 0xf0600000), IP, State::default(), true).unwrap_err(),
            Error::Invalid
        );
        let bad = bytes(new, 0x60645030);
        let (unpredictable, _) = decode(new, &bad, IP, State::default(), true).unwrap();
        assert!(micro::effects(&unpredictable).unwrap().unpredictable);
        assert_eq!(encode(&unpredictable, IP, &mut []), Err(Error::Operand));
        let p = new.with_options(new.options | XNP);
        let wire = bytes(p, 0x60645060);
        let (disabled, _) = decode(p, &wire, IP, State::default(), true).unwrap();
        assert!(!disabled.available);
        assert_eq!(micro::effects(&disabled).unwrap().element_bits, 64);
        assert_eq!(encode(&disabled, IP, &mut []), Err(Error::Profile));
        for (word, moved) in [(0x78780003, 0x78780002), (0x78700003, 0x78700001)] {
            let wire = bytes(new, word);
            let (i, _) = decode(new, &wire, IP, State::default(), true).unwrap();
            let mut out = [0; 4];
            assert_eq!(encode(&i, IP + 8, &mut out), Ok(4));
            assert_eq!(out, bytes(new, moved));
            assert_eq!(
                decode(new, &out, IP + 8, State::default(), true)
                    .unwrap()
                    .0
                    .operands(),
                i.operands()
            );
        }
    }
}
