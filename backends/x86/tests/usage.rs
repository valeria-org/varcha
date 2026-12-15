//! Static input only. These tests run without format or encoding support.
use varcha_core::{Effects, Error, Instruction, Operand, Profile, Target};
use varcha_x86::{Access::*, Register as R, *};

#[derive(Debug)]
struct Uses {
    summary: UsageSummary,
    regs: Vec<RegisterUse>,
    mem: Vec<MemoryUse>,
}

impl Uses {
    fn new(i: &Instruction<'_>) -> Self {
        let (mut regs, mut mem) = (vec![], vec![]);
        let summary = usage(i, |e| match e {
            Usage::Register(v) => regs.push(v),
            Usage::Memory(v) => mem.push(v),
        })
        .unwrap();
        Self { summary, regs, mem }
    }
    fn mode(mode: u32, bytes: &[u8]) -> Self {
        let p = Profile { mode, ..DEFAULT };
        let (i, _) = decode_fields(p, bytes, 0x1000, true).unwrap();
        assert_eq!(i.bytes, bytes);
        let u = Self::new(&i);
        assert_eq!(u.summary.effects, i.effects);
        u
    }
    fn reg(&self, r: R, a: Access) -> RegisterUse {
        self.regs
            .iter()
            .copied()
            .find(|e| e.register == r && e.access == a)
            .unwrap_or_else(|| panic!("missing {r:?} {a:?}: {self:?}"))
    }
}
fn info(bytes: &[u8]) -> Uses {
    Uses::mode(64, bytes)
}

#[test]
fn arithmetic_flags_and_writes_recompute_after_edits() {
    let mut i = decode_fields(DEFAULT, &[0x11, 0xd8], 0, true).unwrap().0;
    let u = Uses::new(&i);
    assert_eq!(u.summary.unknown, 0);
    assert_eq!(u.reg(R::EAX, ReadWrite).zero_extends_to, Some(R::RAX));
    assert_eq!(u.reg(R::EBX, Read).operand, Some(1));
    assert_eq!(
        (u.summary.effects.read, u.summary.effects.written),
        (CF, STATUS)
    );
    i = decode_fields(DEFAULT, &[0x31, 0xd8], 0, true).unwrap().0;
    i.operands[1] = R::EAX.operand();
    i.mnemonic = "";
    i.effects = Effects::default();
    let zero = Uses::new(&i);
    assert_eq!(zero.regs.len(), 1);
    assert_eq!(zero.reg(R::EAX, Write).zero_extends_to, Some(R::RAX));
    assert_eq!(
        (zero.summary.effects.set, zero.summary.effects.undefined),
        (ZF | PF, AF)
    );
    assert_eq!(zero.summary.effects.cleared, CF | OF | SF);
    assert_eq!(
        info(&[0x66, 0x31, 0xc0]).reg(R::AX, Write).zero_extends_to,
        None
    );
    assert_eq!(
        Uses::mode(32, &[0x31, 0xc0])
            .reg(R::EAX, Write)
            .zero_extends_to,
        None
    );
    assert_eq!(info(&[0x88, 0xdc]).reg(R::AH, Write).zero_extends_to, None);
    i.profile = Profile::new(Target::Arm, 32);
    assert_eq!(usage(&i, |_| panic!()), Err(Error::Profile));
}

#[test]
fn accumulator_count_and_condition() {
    let save = info(&[0x9c]);
    assert_eq!(save.summary.effects.read, STATUS | DF | IF | AC);
    assert_eq!(save.mem[0].memory, R::RSP.memory(-8, 64));
    let restore = info(&[0x9d]);
    assert_eq!(restore.summary.effects.written, STATUS | DF | IF | AC);
    let mul = info(&[0xf7, 0xe3]);
    assert_eq!(mul.reg(R::EAX, Read).role, UseRole::Implicit);
    assert_eq!(mul.reg(R::EDX, Write).zero_extends_to, Some(R::RDX));
    assert_eq!(mul.summary.effects.undefined, PF | SF | AF | ZF);
    let loop32 = info(&[0x67, 0xe1, 0]);
    assert_eq!(loop32.reg(R::ECX, ReadWrite).zero_extends_to, Some(R::RCX));
    assert_eq!(loop32.summary.effects.read, ZF);
    let cmov = info(&[0x48, 0x0f, 0x44, 0x03]);
    cmov.reg(R::RAX, ConditionalWrite);
    assert_eq!(cmov.mem[0].access, Read);
    assert_eq!(cmov.summary.effects.read, ZF);
    let cmp = info(&[0xf0, 0x0f, 0xb1, 0x19]);
    assert_eq!(cmp.mem[0].access, ReadConditionalWrite);
    cmp.reg(R::EAX, ReadConditionalWrite);
}

#[test]
fn addresses_are_not_loads() {
    let lea = info(&[0x64, 0x48, 0x8d, 0x44, 0x8b, 0x10]);
    assert_eq!(lea.reg(R::RBX, Read).role, UseRole::AddressBase);
    assert_eq!(lea.reg(R::RCX, Read).role, UseRole::AddressIndex);
    assert_eq!(lea.regs.len(), 3);
    assert_eq!(lea.mem[0].access, Address);
    assert_eq!(lea.mem[0].segment, None);
    assert_eq!(lea.mem[0].memory.displacement, 16);
    assert_eq!(lea.mem[0].memory.scale, 4);
    let nop = info(&[0x0f, 0x1f, 0x44, 0x00, 0]);
    assert_eq!(nop.mem[0].access, Address);
    assert!(nop.regs.is_empty());
    let fs = info(&[0x64, 0x8b, 0x03]);
    assert_eq!(fs.reg(R::FS, Read).role, UseRole::Segment);
    assert_eq!(fs.mem[0].segment, Some(R::FS));
    assert_eq!(fs.mem[0].access, Read);
    let rel = info(&[0x8b, 0x05, 0xfe, 0xff, 0xff, 0xff]);
    assert_eq!(rel.mem[0].memory.target, Some(0x1004));
    assert_eq!(rel.mem[0].memory.width, 32);
}

#[test]
fn stack_uses_mode_width_and_pre_instruction_values() {
    for mode in [16, 32, 64] {
        let push = Uses::mode(mode, &[0x67, 0x50]);
        let sp = R::gpr(4, mode as u16).unwrap();
        let delta = -(i64::from(mode) / 8);
        assert_eq!(push.reg(sp, ReadWrite).role, UseRole::Stack);
        assert_eq!(push.summary.stack_delta, Some(delta));
        assert_eq!(push.mem[0].memory, sp.memory(delta, mode as u16));
        assert_eq!(push.mem[0].segment, Some(R::SS));
        assert_eq!(push.mem[0].address_bits, mode as u8);
        assert_eq!(push.regs.iter().any(|r| r.register == R::SS), mode != 64);
    }
    let push = info(&[0x66, 0x50]);
    assert_eq!(push.mem[0].memory, R::RSP.memory(-2, 16));
    let seg = Uses::mode(32, &[0x1e]);
    assert_eq!(seg.summary.stack_delta, Some(-4));
    assert_eq!(seg.mem[0].memory, R::ESP.memory(-4, 32));
    assert_ne!(seg.summary.unknown & UNKNOWN_WIDTH, 0);
    let pop = info(&[0x8f, 0x44, 0x24, 0x08]);
    assert_eq!(pop.mem[0].access, Write);
    assert_eq!(pop.mem[0].memory, R::RSP.memory(16, 64));
    assert_eq!(pop.mem[1].memory, R::RSP.memory(0, 64));
    assert_eq!(pop.summary.stack_delta, Some(8));
    for bytes in [&[0xc9][..], &[0x5c], &[0x48, 0x89, 0xc4]] {
        let u = info(bytes);
        assert_eq!(u.summary.stack_delta, None);
        assert_ne!(u.summary.unknown & UNKNOWN_STACK, 0);
    }
}

#[test]
fn implicit_frames_and_multi_slot_transfers() {
    let deepest = Uses::mode(32, &[0x66, 0xc8, 0, 0, 0xff]);
    assert_eq!(deepest.summary.stack_delta, Some(-64));
    assert_eq!(deepest.mem.len(), 62);
    assert!(deepest.regs.len() + deepest.mem.len() > 64);
    let enter = info(&[0xc8, 0x10, 0, 3]);
    assert_eq!(enter.summary.stack_delta, Some(-48));
    let stack: Vec<_> = enter
        .mem
        .iter()
        .map(|m| (m.access, m.memory.base, m.memory.displacement))
        .collect();
    assert_eq!(
        stack,
        [
            (Write, 101, -8),
            (Read, 102, -8),
            (Write, 101, -16),
            (Read, 102, -16),
            (Write, 101, -24),
            (Write, 101, -32)
        ]
    );
    let popa = Uses::mode(32, &[0x61]);
    assert_eq!(popa.summary.stack_delta, Some(32));
    assert_eq!(popa.mem.len(), 7);
    assert!(!popa.mem.iter().any(|m| m.memory.displacement == 12));
    let call = info(&[0xe8, 0, 0, 0, 0]);
    assert_eq!(call.summary.stack_delta, Some(-8));
    let ret = info(&[0xc2, 0x10, 0]);
    assert_eq!(ret.summary.stack_delta, Some(24));
    let far = Uses::mode(16, &[0xcb]);
    assert_eq!(far.summary.stack_delta, Some(4));
    assert_ne!(far.summary.unknown & UNKNOWN_STACK, 0);
}

#[test]
fn strings_have_element_width_and_counted_access() {
    let copy = info(&[0x64, 0x67, 0xf3, 0xa5]);
    assert_eq!(copy.summary.effects.read, DF);
    assert_eq!(
        copy.reg(R::ECX, ReadConditionalWrite).zero_extends_to,
        Some(R::RCX)
    );
    copy.reg(R::ESI, ConditionalReadWrite);
    copy.reg(R::EDI, ConditionalReadWrite);
    copy.reg(R::FS, ConditionalRead);
    assert_eq!(copy.mem.len(), 2);
    assert!(
        copy.mem
            .iter()
            .all(|m| m.address_bits == 32 && m.role == UseRole::String && m.memory.width == 32)
    );
    assert!(
        copy.mem
            .iter()
            .any(|m| m.segment == Some(R::ES) && m.access == ConditionalWrite)
    );
    assert!(
        copy.mem
            .iter()
            .any(|m| m.segment == Some(R::FS) && m.access == ConditionalRead)
    );
    let compare = info(&[0xf2, 0xae]);
    assert_eq!(compare.summary.effects.written, STATUS);
    compare.reg(R::RCX, ReadConditionalWrite);
    let f2 = info(&[0xf2, 0xa4]);
    assert_ne!(f2.summary.unknown & UNKNOWN_CONDITION, 0);
    assert!(!f2.regs.iter().any(|r| r.register == R::RCX));
}

#[test]
fn masks_vector_writes_and_vsib() {
    let xmm = R::xmm(2).unwrap();
    let zmm = R::zmm(2).unwrap();
    let k3 = R::opmask(3).unwrap();
    let merge = info(&[0x62, 0xf1, 0x4d, 0x4b, 0xfe, 0xd3]);
    assert_eq!(merge.reg(zmm, ReadConditionalWrite).zero_extends_to, None);
    assert_eq!(merge.reg(k3, Read).role, UseRole::Mask);
    let zero = info(&[0x62, 0xf1, 0x4d, 0x8b, 0xfe, 0xd3]);
    assert_eq!(zero.reg(xmm, Write).zero_extends_to, Some(zmm));
    let legacy = info(&[0x66, 0x0f, 0xfe, 0xd3]);
    assert_eq!(legacy.reg(xmm, ReadWrite).zero_extends_to, None);
    let gather = info(&[0x62, 0xf2, 0x7d, 0x4b, 0x92, 0x54, 0xa1, 1]);
    gather.reg(k3, ReadWrite);
    assert_eq!(gather.mem[0].vsib_bits, 32);
    assert_eq!(gather.mem[0].access, ConditionalRead);
    assert_eq!(
        gather.reg(R::zmm(4).unwrap(), Read).role,
        UseRole::AddressIndex
    );
    let both = info(&[0x62, 0xf2, 0x4f, 0x08, 0x68, 0xdb]);
    both.reg(k3, Write);
    both.reg(R::opmask(2).unwrap(), Write);
}

#[test]
fn apx_operands_stack_and_conditionals() {
    let push = info(&[0x62, 0xf4, 0x7c, 0x18, 0xff, 0xf3]);
    assert_eq!(push.mem.len(), 2);
    assert_eq!(push.summary.stack_delta, Some(-16));
    let lo = R::gpr(21, 8).unwrap();
    let hi = R::gpr(21, 64).unwrap();
    assert_eq!(
        info(&[0x62, 0xfc, 0x7f, 24, 0x4d, 0xc5])
            .reg(lo, Write)
            .zero_extends_to,
        Some(hi)
    );
    assert_eq!(
        info(&[0x62, 0xfc, 0x7f, 8, 0x4d, 0xc5])
            .reg(lo, Write)
            .zero_extends_to,
        None
    );
    let load = info(&[0x62, 0xcc, 0xfc, 8, 0x44, 0x30]);
    assert_eq!(load.mem[0].access, ConditionalRead);
    let store = info(&[0x62, 0xcc, 0xfc, 12, 0x44, 8]);
    assert_eq!(store.mem[0].access, ConditionalWrite);
    assert_eq!(store.summary.effects.read, ZF);
}

#[test]
fn x87_tiles_and_partial_information() {
    let fsqrt = info(&[0xd9, 0xfa]);
    fsqrt.reg(R::ST0, ReadWrite);
    let tile = info(&[0xc4, 0xe2, 0x7b, 0x4b, 0x14, 0x91]);
    assert_eq!(tile.reg(R::RDX, Read).role, UseRole::AddressIndex);
    assert_eq!(tile.mem[0].memory.base, R::RCX.id());
    assert_eq!(tile.mem[0].memory.index, 0);
    assert_ne!(tile.summary.unknown & UNKNOWN_WIDTH, 0);
    assert_ne!(tile.summary.unknown & UNKNOWN_MEMORY, 0);
    let invalid = info(&[0xf0, 0x90]);
    assert_ne!(invalid.summary.unknown & INVALID_USAGE, 0);
}

#[test]
fn explicit_stack_deltas_use_the_actual_sources() {
    // Includes LLVM MC 21.1.0 APX examples. NDD can replace rather than
    // adjust SP. The distinction survives clearing the mnemonic cache.
    let cases: &[(u32, &[u8], Option<i64>)] = &[
        (16, &[0x44], Some(1)),
        (16, &[0x4c], Some(-1)),
        (16, &[0x81, 0xc4, 0xf0, 0xff], Some(-16)),
        (16, &[0x81, 0xec, 0xff, 0xff], Some(1)),
        (32, &[0x44], Some(1)),
        (32, &[0x66, 0x44], None),
        (32, &[0xff, 0xcc], Some(-1)),
        (32, &[0x81, 0xc4, 0xf0, 0xff, 0xff, 0xff], Some(-16)),
        (32, &[0x8d, 0x64, 0x24, 0xf0], Some(-16)),
        (64, &[0x48, 0x83, 0xc4, 0xf0], Some(-16)),
        (64, &[0x48, 0x83, 0xec, 0xf0], Some(16)),
        (64, &[0x48, 0x81, 0xec, 0, 0, 0, 0x80], Some(2147483648)),
        (64, &[0x48, 0xff, 0xc4], Some(1)),
        (64, &[0x48, 0xff, 0xcc], Some(-1)),
        (
            64,
            &[0x48, 0x8d, 0xa4, 0x24, 0x34, 0x12, 0, 0],
            Some(0x1234),
        ),
        (64, &[0x48, 0x8d, 0x64, 0x0c, 8], None), // has an index
        (64, &[0x67, 0x48, 0x8d, 0x64, 0x24, 8], None), // ESP base
        (64, &[0x48, 0x89, 0xe4], Some(0)),
        (64, &[0x48, 0x87, 0xe4], Some(0)),
        (64, &[0x89, 0xe4], None), // clears high bits
        (64, &[0x83, 0xc4, 8], None),
        (64, &[0x48, 0x83, 0xdc, 8], None), // carry input
        (64, &[0x48, 0x03, 0xe0], None),    // unknown addend
        (64, &[0x62, 0xf4, 0xdc, 0x18, 0x83, 0xc4, 0x10], Some(16)),
        (64, &[0x62, 0xf4, 0xdc, 0x18, 0x83, 0xc0, 0x10], None),
        (64, &[0x62, 0xf4, 0xdc, 0x1c, 0x83, 0xec, 0x20], Some(-32)),
        (64, &[0x62, 0xf4, 0xdc, 0x18, 0xff, 0xc4], Some(1)),
        (64, &[0x62, 0xf4, 0xdc, 0x18, 0xff, 0xc8], None),
        (64, &[0x62, 0xf4, 0xdc, 0x18, 0xc1, 0xd8, 0], None),
        (64, &[0x62, 0xf4, 0xdc, 0x18, 0xc1, 0xdc, 0x40], Some(0)),
    ];
    for &(mode, raw, delta) in cases {
        let p = Profile { mode, ..DEFAULT };
        let (mut i, _) = decode_fields(p, raw, 0, true).unwrap();
        assert_eq!(i.bytes, raw);
        let s = Uses::new(&i).summary;
        assert_eq!(s.stack_delta, delta, "{mode}: {raw:02x?} {i:?}");
        assert_eq!(s.unknown & UNKNOWN_STACK != 0, delta.is_none());
        i.mnemonic = "";
        assert_eq!(Uses::new(&i).summary, s);
    }
    let mut i = decode_fields(DEFAULT, &[0x48, 0x83, 0xec, 8], 0, true)
        .unwrap()
        .0;
    i.operands[1] = Operand::Signed(-12);
    assert_eq!(Uses::new(&i).summary.stack_delta, Some(12));
}

#[test]
fn rotations_only_preserve_sp_at_whole_rotations() {
    for imm in 0..=u8::MAX {
        for (reg, period) in [(0xc4, 16), (0xcc, 16), (0xd4, 17), (0xdc, 17)] {
            let rotate = info(&[0x66, 0xc1, reg, imm]);
            assert_eq!(
                rotate.summary.stack_delta,
                ((imm & 31) % period == 0).then_some(0)
            );
        }
        let full = info(&[0x48, 0xc1, 0xdc, imm]);
        assert_eq!(full.summary.stack_delta, (imm & 63 == 0).then_some(0));
        assert_eq!(info(&[0xc1, 0xdc, imm]).summary.stack_delta, None);
    }
    assert_eq!(info(&[0x48, 0xd3, 0xdc]).summary.stack_delta, None);
    assert_eq!(
        info(&[0x66, 0x0f, 0xa4, 0xc4, 16]).summary.stack_delta,
        None
    );
}

#[test]
fn visible_reset_registers_and_entry_selectors() {
    for mode in [16, 32, 64] {
        let init = Uses::mode(mode, &[0x0f, 1, 0xde]);
        let size = if mode == 64 { 64 } else { 32 };
        let count = if mode == 64 { 16 } else { 8 };
        init.reg(R::EAX, Read);
        for n in 0..count {
            init.reg(R::gpr(n, size).unwrap(), Write);
        }
        for seg in [R::ES, R::CS, R::SS, R::DS, R::FS, R::GS] {
            init.reg(seg, Write);
        }
        init.reg(R::cr(0, size).unwrap(), ReadWrite);
        for n in [2, 3, 4] {
            init.reg(R::cr(n, size).unwrap(), Write);
        }
        for n in [0, 1, 2, 3, 6, 7] {
            init.reg(R::dr(n, size).unwrap(), Write);
        }
        assert_eq!(init.regs.len(), usize::from(count) + 17);
        assert!(init.mem.is_empty());
        assert_eq!(init.summary.stack_delta, None);
        assert_eq!(
            init.summary.unknown,
            UNKNOWN_MEMORY | UNKNOWN_STACK | UNKNOWN_REGISTERS
        );
    }
    for mode in [32, 64] {
        for op in [0x05, 0x34] {
            let u = Uses::mode(mode, &[0x0f, op]);
            u.reg(R::CS, Write);
            u.reg(R::SS, Write);
            assert_eq!(u.summary.stack_delta, (op == 5).then_some(0));
        }
    }
}

#[test]
fn vendor_repeat_and_control_fields_are_distinct() {
    for op in [0xc8, 0xd0] {
        let hash = info(&[0xf3, 0x0f, 0xa6, op]);
        hash.reg(R::RAX, ReadConditionalWrite);
        hash.reg(R::RCX, ReadConditionalWrite);
        hash.reg(R::RSI, ConditionalReadWrite);
    }
    let random = info(&[0x0f, 0xa7, 0xc0]);
    random.reg(R::EDX, ReadConditionalWrite);
    random.reg(R::EAX, Write);
    random.reg(R::RDI, ReadConditionalWrite);
    assert_eq!(random.mem[0].access, ConditionalWrite);
    let mont = info(&[0x67, 0xf3, 0x0f, 0xa6, 0xc0]);
    mont.reg(R::EAX, ReadConditionalWrite);
    mont.reg(R::ECX, ReadConditionalWrite);
    mont.reg(R::EDX, ConditionalWrite);
    mont.reg(R::ESI, Read);
    assert_eq!(mont.mem.len(), 2);
    for access in [Read, ConditionalWrite] {
        assert!(
            mont.mem
                .iter()
                .any(|m| m.memory == R::ESI.memory(0, 0) && m.access == access)
        );
    }
    for op in [0xf0, 0xf8] {
        let sized = info(&[0xf3, 0x0f, 0xa6, op]);
        sized.reg(R::RCX, Read);
        assert_eq!(sized.regs.len(), 6);
        for n in [0, 1, 2, 3, 6, 7] {
            sized.reg(R::gpr(n, 64).unwrap(), Read);
        }
        let expected = [
            (R::RAX, Read),
            (R::RDX, Read),
            (R::RBX, Read),
            (R::RSI, ConditionalRead),
            (R::RSI, Write),
            (R::RDI, Write),
        ];
        assert_eq!(sized.mem.len(), expected.len());
        for (base, access) in expected {
            assert!(sized.mem.iter().any(|m| m.segment == Some(R::ES)
                && m.memory == base.memory(0, 0)
                && m.access == access));
        }
    }
}

#[test]
fn hidden_status_controls_do_not_access_data_memory() {
    for raw in [
        &[0x0f, 0x01, 0xdc][..],
        &[0x0f, 0x01, 0xdd],
        &[0x0f, 0x01, 0xf8],
        &[0xf2, 0x0f, 0x01, 0xe8],
        &[0xf2, 0x0f, 0x01, 0xe9],
        &[0xf3, 0x0f, 0x01, 0xed],
        &[0xf3, 0x0f, 0x01, 0xee],
        &[0xf3, 0x0f, 0x01, 0xef],
    ] {
        let u = info(raw);
        assert_eq!(u.summary.unknown, UNKNOWN_REGISTERS, "{raw:02x?}");
        assert!(u.mem.is_empty());
    }
    for raw in [&[0x0f, 0x01, 0xff][..], &[0xf3, 0x0f, 0x01, 0xfa]] {
        let u = info(raw);
        assert!(u.regs.is_empty() && u.mem.is_empty());
        assert_eq!(u.summary.unknown, 0, "{raw:02x?}");
    }
}

#[test]
fn vex_gather_destination_and_zero_count_double_shift() {
    // VPGATHERDD xmm2, [rcx + xmm4*4 + 1], xmm6 keeps masked-off elements
    // and clears the bits above the vector length.
    let g = info(&[0xc4, 0xe2, 0x49, 0x90, 0x54, 0xa1, 0x01]);
    let xmm2 = R::xmm(2).unwrap();
    let dst: Vec<_> = g.regs.iter().filter(|e| e.operand == Some(0)).collect();
    assert_eq!(dst.len(), 2, "{g:?}");
    assert_eq!((dst[0].register, dst[0].access), (xmm2, ConditionalRead));
    assert_eq!((dst[1].register, dst[1].access), (xmm2, Write));
    assert_eq!(dst[1].zero_extends_to, R::zmm(2).ok());
    assert_eq!(g.reg(R::xmm(6).unwrap(), ReadWrite).operand, Some(2));
    // A masked count of zero leaves the flags unchanged but still writes the
    // destination: SHLD esi, ecx, 0 (and 32) clears bits 63:32 of RSI and a
    // read-only memory destination faults (tools/check_shld_zero.rs).
    let one = info(&[0x0f, 0xa4, 0xce, 0x01]);
    for raw in [&[0x0f, 0xa4, 0xce, 0x00][..], &[0x0f, 0xa4, 0xce, 0x20]] {
        let zero = info(raw);
        assert_eq!(zero.regs, one.regs, "{raw:02x?}");
        assert_eq!(zero.reg(R::ESI, ReadWrite).zero_extends_to, Some(R::RSI));
        let e = zero.summary.effects;
        assert_eq!((e.reads, e.writes), (7, 1));
        assert_eq!(e.written | e.cleared | e.set | e.undefined, 0);
    }
    let memory = info(&[0x0f, 0xa4, 0x18, 0x00]);
    assert_eq!(memory.mem.len(), 1);
    assert_eq!(memory.mem[0].access, ReadWrite);
    // A known CL of zero gives the same record as an immediate zero.
    let i = decode_fields(DEFAULT, &[0x0f, 0xa5, 0xce], 0, true)
        .unwrap()
        .0;
    let e = analyze(&i, Some(0));
    assert_eq!((e.writes, e.written | e.undefined), (1, 0));
}
