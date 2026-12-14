//! Decoder and encoder comparison. No AMX hardware is required.
//! See backends/x86/AMX.md for the pinned reference and the LLVM checks.
use iced::{
    CpuidFeature as Cpu, Decoder, Encoder, InstructionInfoFactory, OpAccess, OpKind, Register as R,
};
use std::collections::BTreeSet;
use varcha::{Effects, Operand, x86::*};

fn reg(r: R) -> u16 {
    match r {
        R::None | R::EIP | R::RIP => 0,
        _ if r.is_gpr() => Register::gpr(r.number() as u8, r.size() as u16 * 8)
            .unwrap()
            .id(),
        _ if r.base() == R::TMM0 => Register::tmm(r.number() as u8).unwrap().id(),
        _ => panic!("{r:?}"),
    }
}

struct Sweep {
    total: usize,
    ok: usize,
    bsrinit: usize,
    ids: BTreeSet<u32>,
    info: InstructionInfoFactory,
}
impl Sweep {
    fn case(&mut self, raw: &[u8]) {
        self.total += 1;
        // Test the legacy AMX gates independently of the alternative ACE1 path.
        let p = DEFAULT
            .with_options(ALL_FEATURES | STRICT_ENCODING)
            .with_extensions_hi(0)
            .with_extensions_2(0);
        let mut decoder = Decoder::new(64, raw, 0);
        let d = decoder.decode();
        let result = decode_fields(p, raw, 0, true);
        if let Ok((i, _)) = &result {
            if ace_op(i) == Some(AceOp::Bsrinit) {
                assert!(d.is_invalid() && !i.available);
                assert_eq!(i.bytes.len(), 5);
                assert!(decode_fields(DEFAULT, raw, 0, true).unwrap().0.available);
                self.bsrinit += 1;
                return;
            }
        }
        assert_eq!(
            d.is_invalid(),
            result.is_err(),
            "{raw:02x?} iced={:?}, va={result:?}",
            d.code()
        );
        let Ok((i, fields)) = result else {
            return;
        };
        self.ok += 1;
        self.ids.insert(i.code);
        assert!(is_amx(&i) && i.available);
        assert_eq!(i.bytes.len(), d.len(), "{raw:02x?}");
        assert_eq!(i.operands().len(), d.op_count() as usize, "{raw:02x?}");
        assert!(
            format!("{:?}", d.mnemonic()).eq_ignore_ascii_case(i.mnemonic),
            "{raw:02x?}"
        );
        let ext = AMX_TILE
            | match d.cpuid_features() {
                [Cpu::AMX_TILE] => 0,
                [Cpu::AMX_INT8] => AMX_INT8,
                [Cpu::AMX_BF16] => AMX_BF16,
                [Cpu::AMX_FP16] => AMX_FP16,
                [Cpu::AMX_COMPLEX] => AMX_COMPLEX,
                other => panic!("{raw:02x?} {other:?}"),
            };
        let min = p.with_options(STRICT_ENCODING).with_extensions(ext);
        assert!(decode_fields(min, raw, 0, true).unwrap().0.available);
        for b in 31..=35 {
            if ext & (1 << b) != 0 {
                let minus = p.with_extensions(ALL_EXTENSIONS & !(1 << b));
                assert!(!decode_fields(minus, raw, 0, true).unwrap().0.available);
            }
        }
        let mut expected = Effects::default();
        let info = self.info.info(&d);
        for (k, arg) in i.operands().iter().enumerate() {
            let k = k as u32;
            match info.op_access(k) {
                OpAccess::Read => expected.reads |= 1 << k,
                OpAccess::Write => expected.writes |= 1 << k,
                OpAccess::ReadWrite => {
                    expected.reads |= 1 << k;
                    expected.writes |= 1 << k;
                }
                other => panic!("{raw:02x?} {other:?}"),
            }
            match arg {
                Operand::Reg(id) => {
                    assert_eq!(d.op_kind(k), OpKind::Register);
                    assert_eq!(*id, reg(d.op_register(k)), "{raw:02x?}");
                }
                Operand::Mem(m) => {
                    assert_eq!(d.op_kind(k), OpKind::Memory);
                    assert_eq!(m.width, d.memory_size().size() as u16 * 8, "{raw:02x?}");
                    assert_eq!(m.base, reg(d.memory_base()), "{raw:02x?}");
                    assert_eq!(m.index, reg(d.memory_index()), "{raw:02x?}");
                    if m.index != 0 {
                        assert_eq!(m.scale, d.memory_index_scale() as u8, "{raw:02x?}");
                    }
                    if d.is_ip_rel_memory_operand() {
                        assert_eq!(m.target, Some(d.ip_rel_memory_address()), "{raw:02x?}");
                    } else {
                        let mask = u64::MAX >> (64 - address_bits(p, i.modifiers));
                        assert_eq!(
                            m.displacement as u64 & mask,
                            d.memory_displacement64() & mask,
                            "{raw:02x?}"
                        );
                    }
                }
                _ => panic!("{i:?}"),
            }
        }
        assert_eq!(d.rflags_read() | d.rflags_modified(), 0);
        assert_eq!(i.effects, expected, "{raw:02x?}");
        let off = decoder.get_constant_offsets(&d);
        let disp = fields.displacement.unwrap_or_default();
        assert_eq!(
            (disp.offset as usize, disp.len as usize),
            (off.displacement_offset(), off.displacement_size()),
            "{raw:02x?}"
        );
        let mut reference = Encoder::new(64);
        reference.encode(&d, 0).unwrap();
        let canonical = reference.take_buffer();
        let mut out = [0u8; 15];
        let n = encode(&i, 0, &mut out).unwrap();
        assert_eq!(canonical, out[..n], "{raw:02x?}");
        let rebuilt = from_code(p, i.code, i.modifiers, i.operands()).unwrap();
        let n = encode(&rebuilt, 0, &mut out).unwrap();
        assert_eq!(canonical, out[..n], "{raw:02x?}");
    }
}

fn main() {
    let mut s = Sweep {
        total: 0,
        ok: 0,
        bsrinit: 0,
        ids: BTreeSet::new(),
        info: InstructionInfoFactory::new(),
    };
    // The pinned fork has 15 forms in 14 opcode/prefix pairs. Its 6C
    // definitions predate the two historical TRANSPOSE assignments.
    for (op, pp) in [
        (0x49, 0),
        (0x49, 1),
        (0x49, 3),
        (0x4b, 1),
        (0x4b, 2),
        (0x4b, 3),
        (0x5c, 2),
        (0x5c, 3),
        (0x5e, 0),
        (0x5e, 1),
        (0x5e, 2),
        (0x5e, 3),
        (0x6c, 0),
        (0x6c, 1),
    ] {
        for ext in 0..8 {
            for payload in (pp..=255u8).step_by(4) {
                for mr in 0..=255u8 {
                    s.case(&[
                        0xc4,
                        2 | ext << 5,
                        payload,
                        op,
                        mr,
                        0x24,
                        0x03,
                        0x64,
                        0x19,
                        0x45,
                    ]);
                }
            }
        }
    }
    println!(
        "AMX fields: {} total, {} accepted, {} IDs",
        s.total,
        s.ok,
        s.ids.len()
    );
    assert_eq!((s.total, s.ok, s.ids.len()), (1_835_008, 6088, 15));
    assert_eq!(s.bsrinit, 8);
    println!("{} BSRINIT assignments outside the legacy fork", s.bsrinit);
    let (before, accepted) = (s.total, s.ok);
    // Sweep every scale, stride and base, including missing stride/base.
    for p0 in [0x82, 0xa2, 0xc2, 0xe2] {
        for p1 in [0x79, 0x7a, 0x7b] {
            for mr in [0x14, 0x54, 0x94] {
                for sib in 0..=255u8 {
                    let raw = [0x67, 0xc4, p0, p1, 0x4b, mr, sib, 0x83, 0x64, 0x19, 0x45];
                    s.case(&raw[1..]);
                    s.case(&raw);
                }
            }
        }
    }
    println!(
        "AMX addresses: {} total, {} accepted",
        s.total - before,
        s.ok - accepted
    );
    assert_eq!((s.total - before, s.ok - accepted), (18_432, 18_432));
}
