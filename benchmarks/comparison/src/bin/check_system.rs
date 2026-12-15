//! Differential check of 0F 00 and 0F 01. See backends/x86/FIXED01.md.
//! Inputs are decoded and re-encoded as data only.
use iced::{
    Decoder, Encoder, FlowControl, InstructionInfoFactory, OpAccess, OpKind, Register as R,
    RflagsBits as F,
};
use std::collections::{BTreeMap, BTreeSet};
use varcha::{Flow, Instruction, Operand, Profile, x86::*};

fn gpr(r: R) -> u16 {
    match r {
        R::None | R::EIP | R::RIP => 0,
        _ if r.is_gpr() => Register::gpr(r.number() as u8, r.size() as u16 * 8)
            .unwrap()
            .id(),
        _ => panic!("{r:?}"),
    }
}

fn check_operand(i: &Instruction<'_>, r: &iced::Instruction) {
    assert_eq!(i.operands().len(), r.op_count() as usize);
    match i.operands() {
        [] => {}
        [Operand::Reg(id)] => {
            assert_eq!(r.op0_kind(), OpKind::Register);
            assert_eq!(*id, gpr(r.op0_register()));
        }
        [Operand::Mem(m)] => {
            assert_eq!(r.op0_kind(), OpKind::Memory);
            assert_eq!(m.width, r.memory_size().size() as u16 * 8, "{i:?}");
            assert_eq!(m.base, gpr(r.memory_base()));
            assert_eq!(m.index, gpr(r.memory_index()));
            if m.index != 0 {
                assert_eq!(m.scale, r.memory_index_scale() as u8);
            }
            if r.is_ip_rel_memory_operand() {
                assert_eq!(m.target, Some(r.ip_rel_memory_address()));
            } else {
                let mask = u64::MAX >> (64 - address_bits(i.profile, i.modifiers));
                assert_eq!(m.target, None);
                assert_eq!(
                    m.displacement as u64 & mask,
                    r.memory_displacement64() & mask
                );
            }
        }
        _ => panic!("{i:?}"),
    }
}

fn rflags(mut bits: u32) -> u32 {
    let mut flags = 0;
    for (from, to) in [
        (F::OF, OF),
        (F::SF, SF),
        (F::ZF, ZF),
        (F::AF, AF),
        (F::CF, CF),
        (F::PF, PF),
        (F::DF, DF),
        (F::IF, IF),
        (F::AC, AC),
    ] {
        if bits & from != 0 {
            flags |= to;
            bits &= !from;
        }
    }
    assert_eq!(bits & !F::UIF, 0);
    flags
}

/// Returns whether the reviewed VM entry flag class applied.
fn check_effects(
    i: &Instruction<'_>,
    r: &iced::Instruction,
    info: &mut InstructionInfoFactory,
) -> bool {
    let e = i.effects;
    let access = match info.info(r).op0_access() {
        OpAccess::None | OpAccess::NoMemAccess => (0, 0),
        OpAccess::Read | OpAccess::CondRead => (1, 0),
        OpAccess::Write | OpAccess::CondWrite => (0, 1),
        OpAccess::ReadWrite | OpAccess::ReadCondWrite => (1, 1),
    };
    assert_eq!((e.reads, e.writes), access, "{i:?}");
    let op = fixed01_op(i);
    let mut read = rflags(r.rflags_read());
    let mut written = rflags(r.rflags_written());
    let mut cleared = rflags(r.rflags_cleared());
    // flags/vm-entry in check_effects.rs. SDM Vol. 3C 27.3.2.3: VM entry
    // loads RFLAGS from the guest-state area, and VMfail writes CF or ZF.
    // AMD APM Vol. 2 15.5.1: VMRUN saves the host RFLAGS and loads the guest
    // RFLAGS from the VMCB. iced lists the VMfail constants or a read.
    let tracked = STATUS | IF | DF | AC;
    let vm_entry = match op {
        Some(Fixed01::Vmlaunch | Fixed01::Vmresume) => {
            assert_eq!(
                (read, written, cleared),
                (0, CF | ZF, STATUS & !(CF | ZF)),
                "{i:?}"
            );
            (written, cleared) = (tracked, 0);
            true
        }
        Some(Fixed01::Vmrun) => {
            assert_eq!((read, written, cleared), (tracked, 0, 0), "{i:?}");
            (read, written) = (tracked, tracked);
            true
        }
        _ => false,
    };
    assert_eq!(e.read, read, "{i:?}");
    assert_eq!(e.written, written, "{i:?}");
    assert_eq!(e.set, rflags(r.rflags_set()), "{i:?}");
    assert_eq!(e.cleared, cleared, "{i:?}");
    assert_eq!(e.undefined, rflags(r.rflags_undefined()), "{i:?}");
    let uif = op.and_then(Fixed01::uif);
    assert_eq!(uif == Some(UifAccess::Set), r.rflags_set() & F::UIF != 0);
    assert_eq!(
        uif == Some(UifAccess::Clear),
        r.rflags_cleared() & F::UIF != 0
    );
    assert_eq!(uif == Some(UifAccess::Read), r.rflags_read() & F::UIF != 0);
    assert_eq!((r.rflags_written() | r.rflags_undefined()) & F::UIF, 0);
    assert_eq!(
        diagnostics(i, None).unwrap().requires_ring0,
        r.is_privileged(),
        "{i:?}"
    );
    let flow = match (op, r.flow_control()) {
        // See the ISA references for these two classifications in FIXED01.md.
        (Some(Fixed01::Skinit), FlowControl::Return) => Flow::Indirect,
        (Some(Fixed01::Seamret), FlowControl::Call) => Flow::Return,
        (_, FlowControl::Next) => Flow::Next,
        (_, FlowControl::Call) => Flow::Call,
        (_, FlowControl::Return) => Flow::Return,
        _ => panic!("{i:?}"),
    };
    assert_eq!(i.flow, flow, "{i:?}");
    vm_entry
}

fn check_encoding(i: &Instruction<'_>, r: &iced::Instruction, fixed: bool) {
    let mut dst = [0; 15];
    let (n, fields) = encode_fields(i, 0, &mut dst).unwrap();
    let rebuilt = exact(i, i.operands()).unwrap();
    let mut other = [0; 15];
    assert_eq!(encode_fields(&rebuilt, 0, &mut other), Ok((n, fields)));
    assert_eq!(dst[..n], other[..n]);
    let (j, actual) = decode_fields(i.profile, &dst[..n], 0, true).unwrap();
    assert_eq!(fields, actual);
    assert_eq!(i.code, j.code);
    assert_eq!(i.modifiers, j.modifiers);
    assert_eq!(i.effects, j.effects);
    check_operand(&j, r);
    let mode = i.profile.mode;
    let canonical = Decoder::new(mode, &dst[..n], 0).decode();
    assert_eq!(canonical.len(), n);
    assert_eq!(canonical.code(), r.code());
    assert_eq!(canonical.memory_segment(), r.memory_segment());
    check_operand(i, &canonical);
    // Both encoders retain ignored repeat prefixes on fixed selectors.
    // Descriptor forms can instead drop them or reorder 66 and 67.
    if fixed {
        let mut enc = Encoder::new(mode);
        enc.encode(r, 0).unwrap();
        assert_eq!(dst[..n], enc.take_buffer(), "{i:?}");
    }
}

#[derive(Default)]
struct Sweep {
    tested: usize,
    accepted: usize,
    vm_entries: usize,
    ids: BTreeMap<u32, (iced::Code, String)>,
    codes: BTreeSet<iced::Code>,
}

impl Sweep {
    fn case(&mut self, p: Profile, raw: &[u8], fixed: bool, info: &mut InstructionInfoFactory) {
        self.tested += 1;
        let mut decoder = Decoder::new(p.mode, raw, 0);
        let r = decoder.decode();
        let got = decode_fields(p, raw, 0, true);
        assert_eq!(
            r.is_invalid(),
            got.is_err(),
            "{} {raw:02x?} {:?}",
            p.mode,
            r.code()
        );
        let Ok((i, fields)) = got else { return };
        assert!(i.available, "{i:?}");
        self.accepted += 1;
        assert_eq!(fixed01_op(&i).is_some(), fixed);
        assert_eq!(descriptor_op(&i).is_some(), !fixed && r.op_count() == 1);
        assert_eq!(i.bytes.len(), r.len());
        let prefixes = raw.iter().position(|&b| b == 0x0f).unwrap();
        let mr = raw[prefixes + 2];
        let addr16 = p.mode != 64 && (p.mode == 16) != raw[..prefixes].contains(&0x67);
        let sib = !addr16 && mr < 0xc0 && mr & 7 == 4;
        assert_eq!(
            fields.prefixes,
            Span {
                offset: 0,
                len: prefixes as u8
            }
        );
        assert_eq!(
            fields.opcode,
            Span {
                offset: (prefixes + 1) as u8,
                len: 1
            }
        );
        assert_eq!(i.opcode_offset, prefixes + 1);
        assert_eq!(fields.modrm, Some((prefixes + 2) as u8));
        assert_eq!(fields.sib, sib.then_some((prefixes + 3) as u8));
        assert_eq!(
            decode_summary(p, raw, 0, 7, true).unwrap(),
            varcha::Summary::from_instruction(&i, 7)
        );
        let off = decoder.get_constant_offsets(&r);
        let displacement = fields
            .displacement
            .map(|s| (s.offset as usize, s.len as usize))
            .unwrap_or_default();
        assert_eq!(
            displacement,
            (off.displacement_offset(), off.displacement_size())
        );
        assert!(fields.immediate.is_none() && fields.immediate2.is_none());
        assert_eq!(off.immediate_size() + off.immediate_size2(), 0);
        self.codes.insert(r.code());
        let (code, name) = self
            .ids
            .entry(i.code)
            .or_insert_with(|| (r.code(), format!("{:?}", r.mnemonic()).to_ascii_lowercase()));
        assert_eq!(*code, r.code(), "{raw:02x?}");
        assert_eq!(i.mnemonic, name, "{raw:02x?}");
        check_operand(&i, &r);
        self.vm_entries += usize::from(check_effects(&i, &r, info));
        check_encoding(&i, &r, fixed);
    }

    fn report(&self, mode: u32, scope: &str, expected: (usize, usize, usize)) {
        let ids = self.ids.len();
        assert_eq!(ids, self.codes.len());
        assert_eq!((self.tested, self.accepted, ids), expected);
        println!(
            "{mode} {scope} tested {} accepted {} rejected {} forms {ids}, {} with the reviewed VM entry flags",
            self.tested,
            self.accepted,
            self.tested - self.accepted,
            self.vm_entries
        );
    }
}

fn main() {
    for mode in [16, 32, 64] {
        let p = Profile { mode, ..DEFAULT }.with_options(ALL_FEATURES | STRICT_ENCODING);
        let mut info = InstructionInfoFactory::new();
        let mut selectors = Sweep::default();
        let mut descriptors = Sweep::default();
        for op in [0, 1] {
            for mr in 0..=255 {
                // 01 /4 and /6 are register-capable descriptor forms.
                // D5 and D6 remain part of the RTM group.
                let fixed = op == 1
                    && mr >= 0xc0
                    && !matches!(mr >> 3 & 7, 4 | 6)
                    && !matches!(mr, 0xd5 | 0xd6);
                let sweep = if fixed {
                    &mut selectors
                } else {
                    &mut descriptors
                };
                let rex: &[u8] = match (mode, fixed) {
                    (64, true) => &[
                        0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
                        0x4c, 0x4d, 0x4e, 0x4f,
                    ],
                    (64, false) => &[0, 0x40, 0x41, 0x46, 0x48, 0x49, 0x4f],
                    _ => &[0],
                };
                for prefix in [
                    0u16, 0x66, 0xf2, 0xf3, 0x66f2, 0x66f3, 0xf266, 0xf366, 0xf2f3, 0xf3f2,
                ] {
                    let [first, second] = prefix.to_be_bytes();
                    for &rex in rex {
                        for addr in [0, 0x67] {
                            for seg in [0, 0x64] {
                                let mut raw = Vec::with_capacity(13);
                                raw.extend(
                                    [seg, addr, first, second, rex]
                                        .into_iter()
                                        .filter(|b| *b != 0),
                                );
                                // The five-byte suffix can supply SIB and disp32.
                                raw.extend([0x0f, op, mr, 0x88, 0x91, 0x82, 0x63, 0x75]);
                                sweep.case(p, &raw, fixed, &mut info);
                            }
                        }
                    }
                }
            }
        }
        let (fixed, other) = if mode == 64 {
            ((31_280, 14_348, 69), (130_480, 111_608, 35))
        } else {
            ((1_840, 596, 52), (18_640, 15_432, 28))
        };
        selectors.report(mode, "fixed", fixed);
        descriptors.report(mode, "descriptor+RTM", other);
        let vm_entries = if mode == 64 { 816 } else { 48 };
        assert_eq!(
            (selectors.vm_entries, descriptors.vm_entries),
            (vm_entries, 0)
        );
    }
}
